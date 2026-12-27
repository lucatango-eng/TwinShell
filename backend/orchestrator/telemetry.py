#SISTEMA DI TELEMETRIA PER IL MONITORAGGIO DELLE PRESTAZIONI E DELLO STATO DEL SISTEMA


#Telemetria degli ambienti isolati (RF-13, RF-15, RF-16 lato backend, RF-14 processi).
#per ogni ambiente partono tre thread daemon che leggono dal Docker Engine:

#* statistiche CPU/RAM (equivalente di ``docker stats``), una lettura al secondo (RNF-07);
#* log stdout/stderr (equivalente di ``docker logs -f``);
#* elenco processi (equivalente di ``docker top``), solo per la sandbox dei file.

#I dati finiscono in un ``TelemetrySink`` (la scansione), che li tiene in un buffer
#circolare (lista di dimensione fissa che, quando è piena, scarta il dato più vecchio) per la dashboard. I thread si fermano da soli quando il container viene
#rimosso, oppure quando si chiama ``stop()``.



#---------------------------------------------------------------------
#BLOCCO 1: IMPORT
from __future__ import annotations

import logging #sistema di log del backend
import re
import threading
import time
from datetime import datetime
from typing import Protocol  #per definire un contratto (interfaccia)

from backend.config import Settings #soglia 90%, intervallo 1 s, limite 1 vCPU
from backend.orchestrator.models import DetectedEvent, EnvironmentKind, Environment, EventKind, LogLine, TelemetrySample

log = logging.getLogger(__name__)

#---------------------------------------------------------------------
#BLOCCO 2: DEFINIZIONE DELLE COSTANTI 
#sono le regole con cui il monitor decide cosa è sospetto
#definisce le regole dell'"allarme": quali righe di log sono errori gravi (RF-15) e quali processi sono normali nella sandbox (RF-14).
#  Tutto ciò che è fuori dalla lista dei processi attesi verrà segnalato.

# Errori critici che RF-15 considera anomalia nei log
CRITICAL_LOG_PATTERN = re.compile(    #trasforma il testo della regex in un oggetto pronto all'uso
    r"\b(CRITICAL|FATAL|PANIC)\b|Segmentation fault|core dumped|Traceback \(most recent call last\)",
    re.IGNORECASE,
)
# Processi della catena di avvio della sandbox: tutto il resto è "non atteso" (RF-14)
EXPECTED_PROCESS_MARKERS = ("/opt/runner/", "/sandbox/sample")  #runner e sample (file analizzato) sono i due processi principali della sandbox, tutto il resto è sospetto (non atteso)

# Inizio delle righe con cui il runner segnala un documento sospetto (documenti.py)
ACTIVE_CONTENT_PREFIX = "[twinshell] SOSPETTO: "

#---------------------------------------------------------------------\
#BLOCCO 3: DEFINIZIONE SINK
#Questa classe non fa niente: descrive solo la forma della destinazione del flusso dati. Dice: "chiunque voglia ricevere i dati del monitor deve avere questi tre metodi"
#   EnvironmentMonitor  ──add_sample()──▶ ┐
#   (produttore)        ──add_log()─────▶ ├─  TelemetrySink  (chiunque abbia questi 3 metodi)
#                       ──add_event()───▶ ┘

class TelemetrySink(Protocol):
    def add_sample(self, sample: TelemetrySample) -> None: ...  # metodo che riceve un campione CPU/RAM (thread 1)
    def add_log(self, line: LogLine) -> None: ... #Riceve una riga di log del container (thread 2).
    def add_event(self, event: DetectedEvent) -> None: ... #Riceve un allarme (RF-14, RF-15): "processo non atteso" o "anomalia di log o risorse".


#----------------------------------------------------------------------
#BLOCCO 4-5: FUNZIONI DI CALCOLO
#Ogni secondo Docker ci manda le statistiche del container (come docker stats). 
#Ma non ci dice "il container usa il 95% di CPU": ci dà dei contatori grezzi in nanosecondi.
#Devo trasformare quei contatori in percentuale leggibile di CPU rispetto al limite assegnato (100% = 1 vCPU pieno se limite 1).
def cpu_percent_of_limit(stats: dict, cpu_limit: float) -> float:
    """Percentuale di CPU rispetto al limite assegnato (100% = 1 vCPU pieno se limite 1)."""
    try:
        cpu = stats["cpu_stats"]
        pre = stats["precpu_stats"]
        cpu_delta = cpu["cpu_usage"]["total_usage"] - pre["cpu_usage"]["total_usage"]
        sys_delta = cpu.get("system_cpu_usage", 0) - pre.get("system_cpu_usage", 0)
        online = cpu.get("online_cpus") or len(cpu["cpu_usage"].get("percpu_usage") or [1])
    except (KeyError, TypeError):
        return 0.0
    if cpu_delta <= 0 or sys_delta <= 0:
        return 0.0
    cores_used = cpu_delta / sys_delta * online
    return 100.0 * cores_used / cpu_limit if cpu_limit else 0.0
# QUesta funzione confronta due letture consecutive dei contatori di Docker e calcola
#  quanta parte della sua vCPU il container sta usando, restituendo 0.0 invece di crashare
#  quando i dati mancano.

def memory_usage(stats: dict) -> tuple[int, int]: #Calcola quanta RAM sta usando davvero il container e qual è il suo limite
    #restituisce due numeri insieme, una tupla
    """Memoria usata (senza page cache) e limite, compatibile con cgroup v1 e v2."""  #Non considero la page cache di Linux perché non è memoria "vera" usata dal container, ma solo dati temporanei che il kernel può liberare in qualsiasi momento.
    mem = stats.get("memory_stats") or {}
    usage = int(mem.get("usage", 0))
    details = mem.get("stats") or {}
    cache = details.get("inactive_file", details.get("total_inactive_file", details.get("cache", 0)))
    return max(usage - int(cache), 0), int(mem.get("limit", 0))
#calcola la RAM davvero usata togliendo la cache che Linux può liberare (su qualsiasi versione di cgroup)

def _parse_docker_timestamp(raw: str) -> float:  #Nel blocco 10 chiediamo a Docker di restituirci un timestamp in formato RFC3339 (ISO8601) con nanosecondi. Ma Python non sa leggere i nanosecondi, quindi dobbiamo tagliarli via.
    # Docker restituisce RFC3339 con nanosecondi: 2026-12-03T10:00:00.123456789Z
    try:
        base = raw.rstrip("Z").split(".")[0]
        return datetime.fromisoformat(base + "+00:00").timestamp()
    except ValueError:
        return time.time()
#trasforma l'orario testuale dei log di Docker in un numero, così log e grafici usano lo stesso orologio

#----------------------------------------------------------------------
#BLOCCO 6: IMPLEMENTAZIONE DEL MONITOR
#Assegno un monitor a ogni container isolato. Il monitor legge le statistiche, i log e i processi del container e li invia al TelemetrySink (la scansione). Se rileva anomalie, le segnala come eventi.   

class EnvironmentMonitor:
    """Raccoglie telemetria ed eventi per un singolo ambiente isolato."""

    def __init__(self, container, environment: Environment, settings: Settings, sink: TelemetrySink):
        self._container = container
        self._env = environment
        self._settings = settings
        self._sink = sink
        #Salva i quattro parametri dentro l'oggetto
        self._stop = threading.Event() #La bandierina di stop. Un Event è un segnale condiviso tra thread, con due stati: abbassata (all'inizio) o alzata.
        self._threads: list[threading.Thread] = []  #Una lista vuota in cui start() metterà i thread creati
        self._anomaly_reported = False #Ricorda se l'evento "Anomalia di log o risorse" è già stato segnalato per questo container
        self._seen_processes: set[str] = set()  #Un insieme (set) dei comandi di processi già segnalati
        self._lock = threading.Lock() #Il lucchetto. Risolve un problema tipico dei programmi con più thread: la race condition (condizione di corsa).
        self.area = "File" if environment.kind is EnvironmentKind.FILE_SANDBOX else "Database"
        #__init__ crea il monitor di un container e prepara tutto ciò che servirà ai thread: i dati da leggere, la bandierina per fermarli, il lucchetto contro i doppioni e la memoria di cosa è già stato segnalato. Non avvia ancora nulla.

    # ciclo di vita

    def start(self) -> None:   #accende: crea e avvia i thread
        targets = [self._stats_loop, self._logs_loop]
        if self._env.kind is EnvironmentKind.FILE_SANDBOX:
            targets.append(self._process_loop)
        for target in targets:
            t = threading.Thread(target=self._guard(target), name=f"{target.__name__}-{self._env.name}", daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self, join_timeout: float = 2.0) -> None:  #spegne: alza la bandierina e aspetta che i thread finiscano
        self._stop.set()
        for t in self._threads:
            t.join(timeout=join_timeout)

    def _guard(self, fn):  #protegge: impedisce che un errore in un thread faccia rumore o danni
        def run():
            try:
                fn()
            except Exception as exc:  # il container è stato rimosso: fine normale
                if not self._stop.is_set():
                    log.debug("monitor %s terminato: %s", self._env.name, exc)
        return run

#start() accende 2 o 3 thread paralleli (il controllo processi solo per i file), stop() alza la bandierina e aspetta al massimo 2 secondi per ciascuno, e _guard() avvolge ogni thread in una rete di sicurezza: la fine "normale" (container rimosso) non riempie il log di falsi errori.

    #SOTTOBLOCCO 6.3 : ALLARMI, qui definisco il cervello del monitor: quando rileva anomalie, le segnala al TelemetrySink come eventi. Gli eventi sono di due tipi: "processo non atteso" (RF-14) e "anomalia di log o risorse" (RF-15). Il primo può essere segnalato più volte, il secondo solo una volta per container.
   #I thread (blocchi 9-11) raccolgono i dati e li passano a questi metodi, che decidono se c'è qualcosa di sospetto. Se sì, creano un DetectedEvent e lo consegnano al sink.
    # -- anomalie (RF-15): segnalate al massimo una volta per ambiente
    def _report_anomaly(self, detail: str) -> None:
        with self._lock:
            if self._anomaly_reported:
                return
            self._anomaly_reported = True
        self._sink.add_event(DetectedEvent(EventKind.LOG_RESOURCE_ANOMALY, self.area, detail))

    def check_sample(self, sample: TelemetrySample) -> None:  #Calcola la soglia in percentuale: anomaly_ratio in config.py vale 0.90, quindi threshold = 90.0.
        threshold = 100.0 * self._settings.anomaly_ratio
        if sample.cpu_percent > threshold:   #se la cpu supera il limite prestabilito, ho anomalia di sistema
            self._report_anomaly(f"CPU al {sample.cpu_percent:.0f}% del limite (soglia {threshold:.0f}%)")
        elif sample.memory_percent > threshold:
            self._report_anomaly(f"Memoria al {sample.memory_percent:.0f}% del limite (soglia {threshold:.0f}%)")

    def check_log(self, line: LogLine) -> None:
        if line.text.startswith(ACTIVE_CONTENT_PREFIX):
            detail = line.text.removeprefix(ACTIVE_CONTENT_PREFIX)[:200]
            self._sink.add_event(DetectedEvent(EventKind.ACTIVE_CONTENT, self.area, detail))
            return
        if CRITICAL_LOG_PATTERN.search(line.text):
            self._report_anomaly(f"Errore critico nei log: {line.text[:200]}")

    def check_processes(self, commands: list[str]) -> None:  #Riceve la lista dei comandi in esecuzione nel container (dal thread del blocco 11) e li controlla uno per uno
        for cmd in commands:
            if any(marker in cmd for marker in EXPECTED_PROCESS_MARKERS) or cmd in self._seen_processes:  #è un processo atteso/il comando contiene almeno uno dei percorsi attesi? Controlla l'insieme del blocco 6. Il thread chiama questo metodo ogni secondo: senza questo controllo, un processo sospetto acceso per 20 secondi genererebbe 20 eventi.
                continue
            self._seen_processes.add(cmd)  #il processo è nuovo e non atteso
            self._sink.add_event(DetectedEvent(EventKind.UNEXPECTED_PROCESS, self.area, f"Processo avviato: {cmd[:200]}")) #Crea l'evento "Avvio di processi non attesi" con il comando (tagliato a 200 caratteri, come sopra) e lo consegna.


 #il sottoblocco trasforma i dati grezzi in eventi: un'anomalia (CPU/RAM oltre il 90% o errore critico nei log) segnalata una sola volta grazie al lucchetto, e un evento per ogni processo diverso non previsto


    #SOTTOBLOCCO 6.4: THREAD CHE RACCOLGONO I DATI (rimo metodo per i thread)
    def _stats_loop(self) -> None:   #per tutta la durata della scansione legge CPU e RAM del container, consegna il campione al sink, controlla la soglia del 90%
        last = 0.0
        for stats in self._container.stats(stream=True, decode=True):
            if self._stop.is_set():
                return
            now = time.time()
            if now - last < self._settings.telemetry_interval_seconds * 0.5:
                continue  # Docker può inviare letture ravvicinate: teniamo ~1 al secondo
            last = now
            mem, limit = memory_usage(stats)
            sample = TelemetrySample(
                timestamp=now,
                environment=self._env.kind.value,
                cpu_percent=cpu_percent_of_limit(stats, self._settings.sandbox_cpus),
                memory_bytes=mem,
                memory_limit_bytes=limit or self._settings.sandbox_memory_bytes,
            )
            self._sink.add_sample(sample)
            self.check_sample(sample)
    #ascolta il flusso continuo di docker stats, ne tiene circa uno al secondo (RNF-07), lo trasforma in un TelemetrySample con i calcoli dei blocchi 4-5, lo consegna alla dashboard e lo controlla contro la soglia del 90%. Si ferma con la bandierina o quando il container sparisce.

    #SOTTOBLOCCO 6.5: THREAD CHE RACCOLGONO I LOG (Secondo metodo per i thread)
    #raccoglie tutto ciò che il programma nel container scrive a schermo, cioè il file analizzato (o il runner) nella sandbox, oppure postgres nella replica
    def _logs_loop(self) -> None:
        stream = self._container.logs(stream=True, follow=True, timestamps=True, stdout=True, stderr=True)
        buffer = b""
        for chunk in stream:
            if self._stop.is_set():
                return
            buffer += chunk
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                text = raw.decode("utf-8", errors="replace")
                ts_raw, _, message = text.partition(" ")
                line = LogLine(_parse_docker_timestamp(ts_raw), self._env.kind.value, message)
                self._sink.add_log(line)
                self.check_log(line)
    #_logs_loop() ascolta docker logs -f, ricompone in righe intere i pezzi di bytes che arrivano tagliati, li decodifica senza farsi bloccare da byte non validi, separa orario e messaggio, e consegna ogni riga alla dashboard e al controllo degli errori critici.

    #SOTTOBLOCCO 6.6: THREAD CHE CONTROLLANO I PROCESSI (Terzo metodo per i thread, solo per la sandbox dei file)
    #attivo solo nella sandbox dei file (lo decide start() nel blocco 7). Ogni secondo chiede a Docker quali programmi stanno girando nel container e passa la lista a check_processes() (blocco 8), che segnala quelli non attesi (RF-14).
    def _process_loop(self) -> None:
        while not self._stop.wait(self._settings.telemetry_interval_seconds):
            top = self._container.top(ps_args="-eo pid,args")
            titles = top.get("Titles") or []
            idx = titles.index("COMMAND") if "COMMAND" in titles else (titles.index("CMD") if "CMD" in titles else -1)
            commands = [row[idx] if idx >= 0 else " ".join(row) for row in top.get("Processes") or []]
            self.check_processes(commands)

