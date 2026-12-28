#Orchestratore Docker di TwinShell.

#Gestisce il ciclo di vita degli ambienti isolati, seguendo lo schema visto a
#lezione (create -> start -> stop -> rm):

#* RF-06  sandbox effimera dedicata a un singolo file;
#* RF-07  arresto del file alla fine della finestra di osservazione (RNF-06);
#* RF-08  replica del database ricostruita dal dump su rete interna;
#* RF-20  rimozione di container, reti e file temporanei a fine scansione;
#* RF-21  interruzione oltre la durata massima (RNF-08);
#* RF-22  rilevamento dell'arresto imprevisto di un ambiente.

#Il backend parla con il Docker daemon tramite il Docker SDK per Python
#(architettura client-server: il backend è il client, il daemon è il Docker_Host).

#BLOCCO 1 - IMPORT E COSTANTI

from __future__ import annotations
import io
import logging
import secrets
import shutil
import tarfile
import threading
import time
from pathlib import Path

import docker
from docker.errors import APIError, ImageNotFound, NotFound

from backend.config import Settings
from backend.orchestrator import policies
from backend.orchestrator.models import (
    DatabaseConnection,
    Environment,
    EnvironmentCrashed,
    EnvironmentKind,
    OrchestratorError,
    ScanTimeout,
)
from backend.orchestrator.telemetry import EnvironmentMonitor, TelemetrySink

log = logging.getLogger(__name__)

SAMPLE_DIR = "/sandbox"
SAMPLE_NAME = "sample"
DUMP_DIR = "/docker-entrypoint-initdb.d"
DB_PORT = 5432

#----------------------------------------------------------------
# BLOCCO 2: ARCHIVIO TAR 
def _tar_single_file(data: bytes, name: str, uid: int, gid: int, mode: int) -> bytes:
    """Prepara l'archivio per ``put_archive`` (come ``docker cp``) con proprietario e permessi."""
    buf = io.BytesIO() #Crea un file finto in memoria RAM: si comporta come un file vero (ci si può scrivere e leggere), ma non tocca il disco
    with tarfile.open(fileobj=buf, mode="w") as tar:  #Apre un archivio tar per scriverci dentro
        info = tarfile.TarInfo(name) #ogni file ha un'intestazione (header), una specie di etichetta che descrive il file: nome, dimensione, proprietario, permessi, data
        info.size = len(data)
        info.uid, info.gid, info.mode = uid, gid, mode
        info.mtime = int(time.time())
        tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()
#impacchetta in memoria il file dell'utente in un archivio tar, l'unico formato che Docker
#  accetta per copiare file in un container, fissando nell'etichetta nome, proprietario 
# (nobody o postgres) e permessi minimi (0o500 o 0o400), senza scrivere niente sul disco 
# dell'host.

#----------------------------------------------------------------
#BLOCCO 3: SCANSESSION E INIT ("cantiere" dell'orchestratore con watchdog)
#watchdog ("cane da guardia", cotnrollo dei 600 secondi) e pulizia confermata (alla fine tutto viene cancellato)
class ScanSession:
    #è l'oggetto che gestisce una singola scansione dall'inizio alla fine, tenendo d'occhio questi due pericoli:
    #1)che la scansione non duri troppo: massimo 600 secondi (RF-21);
    #2)che alla fine non resti niente in giro, anche se qualcosa va storto (RF-20).

    def __init__(self, orchestrator: "DockerOrchestrator", scan_id: str, sink: TelemetrySink):
        #Prepara tutto ciò che servirà, ma non avvia niente (preparazione della "sveglia")
        self.orchestrator = orchestrator
        self.settings = orchestrator.settings
        self.scan_id = scan_id
        self.sink = sink
        #informazioni ricevute dentro l'oggetto
        self.work_dir = Path(self.settings.work_dir) / scan_id
        #Ogni scansione ha una cartella sua per il file caricato dall'utente:
        self._cancelled = threading.Event() #bandierina per i 600 secondi
        self._timed_out = False #un boolean che fa capire se scansione è stata fermata
        #Due variabili per gestire l'interruzione:
        self._monitors: list[EnvironmentMonitor] = [] #Una lista vuota in cui finiranno i monitor di telemetry.py avviati in questa scansione
        self._timer = threading.Timer(self.settings.scan_max_seconds, self._on_timeout) #Il cronometro della scansione, il watchdog di RF-21.
        self._timer.daemon = True
        self.started_at = 0.0 #L'orario di inizio della scansione.
    #La ScanSession è il fascicolo di una singola scansione: il suo __init__ prepara la
    #  cartella di lavoro, la bandierina per fermarsi, la lista delle telecamere e la sveglia
    #  dei 600 secondi (RF-21), senza ancora avviare nulla.

    
    #SOTTOBLOCCO 3.1 - pulizia container (gestione sveglia), rispetto RF20
    def __enter__(self) -> "ScanSession": #cosa succede quando scansione inizia
        self.work_dir.mkdir(parents=True, exist_ok=True) #crea cartella scansione
        self.started_at = time.time() #segna l'ora d'inizio
        self._timer.start() #fa partire la sveglia dei 600 secondi 
        return self #restituisce le sessiione

    def __exit__(self, exc_type, exc, tb) -> bool: #cosa succede quando scansione finisce
        self._timer.cancel() #spegne la sveglia
        self.cleanup() #pulisce tutto
        if self._timed_out and (exc_type is None or not issubclass(exc_type, ScanTimeout)):
            # Il watchdog ha distrutto i container: qualunque errore successivo è
            # una conseguenza del timeout, che è il messaggio giusto per l'utente.
            raise ScanTimeout(f"scansione {self.scan_id} oltre {self.settings.scan_max_seconds:.0f} s")
        return False
    #se la sveglia è suonata (600 secondi), all'utente si dice sempre "tempo scaduto", qualunque altro errore sia comparso.

    def cleanup(self) -> None: #cosa succede quando scansione finisce (RF-20: a fine scansione non deve restare niente)
        for monitor in self._monitors: 
            monitor.stop(join_timeout=0.5)
        self._monitors.clear() #spegne i monitor di telemetry.py
        self.orchestrator.destroy_scan(self.scan_id) #distrugge container
        shutil.rmtree(self.work_dir, ignore_errors=True) #cancella i file
    
    #SOTTOBLOCCO 3.2 - rispetto del RF21, utente deve sapere quando scansione viene interrotta per superamento 600
    def _on_timeout(self) -> None: #Cosa fa la sveglia quando suona?
        log.warning("scansione %s: superati %.0f s, interruzione", self.scan_id, self.settings.scan_max_seconds) #lascia nota nel log 
        self._timed_out = True #annota il motivo su un "registro"
        self._cancelled.set() #bandierina di annullamento
        self.orchestrator.destroy_scan(self.scan_id) #distrugge i container

    @property #La property offre un modo ufficiale di sola lettura: si può chiedere "è andata in timeout?", ma non si può scrivere
    def timed_out(self) -> bool:
        return self._timed_out

    def checkpoint(self) -> None: #Come fa la scansione ad accorgersi della sveglia e fermarsi?
        #controllo bandierina
        """Da chiamare nei cicli lunghi (anche dal motore SQLi) per interrompersi subito."""
        if self._cancelled.is_set():
            raise ScanTimeout(f"scansione {self.scan_id} interrotta")

    def wait(self, seconds: float) -> None: #Come fa la scansione ad accorgersi della sveglia e fermarsi?
        """Attesa interrompibile dal watchdog."""
        if self._cancelled.wait(seconds):
            self.checkpoint()
    #Quando scadono i 600 secondi la sveglia chiama _on_timeout(), che annota il timeout, 
    # alza la bandierina di annullamento e distrugge subito i container. La scansione se ne
    #  accorge con checkpoint(), oppure viene svegliata immediatamente da wait(), e lancia
    #  ScanTimeout: così esce dal with e viene pulita (RF-21)
    
    #SOTTOBLOCCO 3.3 - Analisi di un file
    def _monitor(self, env: Environment) -> None:
        container = self.orchestrator.client.containers.get(env.container_id)
        monitor = EnvironmentMonitor(container, env, self.settings, self.sink)
        monitor.start()
        self._monitors.append(monitor)

    def start_file_sandbox(self, file_path: Path, original_name: str = "") -> Environment: #crea e avvia la sandbox
        self.checkpoint() #tempo è valido?
        env = self.orchestrator.create_file_sandbox(self.scan_id, file_path, original_name) 
        self.orchestrator.start(env) #avvia il container
        self._monitor(env) #accende subito la telecamera
        return env

    def observe_file(self, env: Environment) -> dict: #osserva per 30 secondi, poi ferma
        """RF-07: lascia girare il file per RNF-06 secondi, poi lo ferma.

        Il file può terminare prima da solo (non è un errore). È un guasto (RF-22)
        se il container sparisce, viene ucciso per memoria o il runner fallisce.
        """
        deadline = time.monotonic() + self.settings.file_observation_seconds #deadline (scadenza) = adesso + 30 secondi
        while time.monotonic() < deadline:
            #per misurare durate e scadenze uso monotonic e non time
            self.wait(min(self.settings.health_check_interval_seconds, max(deadline - time.monotonic(), 0)))
            state = self.orchestrator.check_health(env, exit_is_failure=False)
            if state["Status"] == "exited":
                break
        self.orchestrator.stop(env)
        state = self.orchestrator.check_health(env, exit_is_failure=False)
        return {"exit_code": state.get("ExitCode"), "duration": time.time() - env.created_at}
    #start_file_sandbox() controlla il tempo, fa creare la sandbox con il file dentro (RF-06)
    # , la avvia e accende subito la telecamera con _monitor(). observe_file() la osserva per
    #  30 secondi con un controllo di salute ogni secondo (RF-22), esce prima se il file 
    # finisce da solo, poi la ferma con docker stop (RF-07) e restituisce codice di uscita e
    #  durata

    #SOTTOBLOCCO 3.4 - Analisi database

    def start_db_replica(self, dump_path: Path) -> tuple[Environment, DatabaseConnection]: #per preparare la replica
        self.checkpoint()
        env, conn = self.orchestrator.create_db_replica(self.scan_id, dump_path)
        self.orchestrator.start(env)
        self._monitor(env)
        self.orchestrator.attach_backend(env)
        self.orchestrator.wait_db_ready(env, conn, self)
        return env, conn

    def ensure_alive(self, env: Environment) -> None:
        """RF-22 durante i test sul database: la replica non deve mai fermarsi."""
        self.checkpoint()
        self.orchestrator.check_health(env, exit_is_failure=True)

#BLOCCO 4 - classe DockerOrchestrator
#ScanSession decide cosa fare e quando. DockerOrchestrator sa come farlo, perché parla con
# Docker. Ce n'è uno solo per tutto il backend, e tutte le sessioni lo condividono.
#Questo blocco contiene ciò che serve all'avvio del backend. Possiamo definirloc ome il "muratore" 


class DockerOrchestrator: 
    def __init__(self, settings: Settings, client: docker.DockerClient | None = None):
        self.settings = settings
        self.client = client or docker.from_env()

    def session(self, scan_id: str, sink: TelemetrySink) -> ScanSession: #Crea una ScanSession passandole self, cioè il muratore stesso
        return ScanSession(self, scan_id, sink)

    def ensure_images(self) -> None: #Per creare un container serve la sua immagine
        """Verifica le immagini all'avvio: un ``docker pull`` durante la scansione
        consumerebbe il tempo di RNF-03/RNF-04."""
        try:
            self.client.images.get(self.settings.sandbox_image) #cerca immagine su computer
        except ImageNotFound as exc:
            raise OrchestratorError(
                f"immagine {self.settings.sandbox_image} assente: eseguire "
                f"'docker build -t {self.settings.sandbox_image} ./sandbox'"
            ) from exc
        try:
            self.client.images.get(self.settings.db_image)
        except ImageNotFound:
            log.info("download immagine %s", self.settings.db_image)
            self.client.images.pull(self.settings.db_image)

    def reap_orphans(self) -> int:
        """Rimuove ambienti rimasti da un arresto anomalo del backend (RU-04)."""
        label = f"{policies.LABEL_MANAGED}=true"
        removed = 0
        for container in self.client.containers.list(all=True, filters={"label": label}):
            self._remove_container(container)
            removed += 1
        for network in self.client.networks.list(filters={"label": label}):
            self._remove_network(network)
        return removed
    
    # ------------------------------------------------------------------
    #SOTTOBLOCCO 4.1 - 

    def _name(self, scan_id: str, kind: EnvironmentKind) -> str:
        return f"twinshell-{kind.value.replace('_', '-')}-{scan_id[:12]}"

    def create_file_sandbox(self, scan_id: str, file_path: Path, original_name: str = "") -> Environment:
        """RF-06: container dedicato al solo file, con il file copiato dentro."""
        name = self._name(scan_id, EnvironmentKind.FILE_SANDBOX)
        opts = policies.file_sandbox_options(
            self.settings, scan_id, name, policies.safe_extension(original_name)
        )
        container = self.client.containers.create(**opts)
        env = Environment(scan_id, EnvironmentKind.FILE_SANDBOX, container.id, name)
        data = Path(file_path).read_bytes()
        uid, gid = (int(x) for x in policies.SANDBOX_USER.split(":"))
        archive = _tar_single_file(data, SAMPLE_NAME, uid, gid, 0o500)
        if not container.put_archive(SAMPLE_DIR, archive):
            raise OrchestratorError("copia del file nella sandbox fallita")
        return env

    
    def create_db_replica(self, scan_id: str, dump_path: Path) -> tuple[Environment, DatabaseConnection]:
        """RF-08: rete interna + container database con il dump caricato all'avvio."""
        name = self._name(scan_id, EnvironmentKind.DB_REPLICA)

        # La rete va creata prima del container, che ci nasce già collegato.
        # È "internal": la replica non può raggiungere Internet.
        network_name = f"twinshell-net-{scan_id[:12]}"
        self.client.networks.create(network_name, **policies.internal_network_options(scan_id))

        # Password casuale, diversa a ogni scansione: il modulo secrets è fatto per
        # questo, mentre random è prevedibile.
        db_name, db_user = "replica", "twinshell"
        password = secrets.token_urlsafe(24)
        opts = policies.db_replica_options(
            self.settings, scan_id, name, network_name, db_name, db_user, password
        )
        container = self.client.containers.create(**opts)
        env = Environment(scan_id, EnvironmentKind.DB_REPLICA, container.id, name, network=network_name)

        # All'avvio l'immagine postgres esegue da sola i file .sql che trova in DUMP_DIR.
        # Il dump è dell'utente postgres (70) e in sola lettura (0o400).
        dump = Path(dump_path).read_bytes()
        archive = _tar_single_file(dump, "00-dump.sql", policies.POSTGRES_UID, policies.POSTGRES_UID, 0o400)
        if not container.put_archive(DUMP_DIR, archive):
            raise OrchestratorError("copia del dump nella replica fallita")

        # Le "chiavi" per il motore SQLi: sulla rete interna il nome del container
        # funziona come indirizzo.
        conn = DatabaseConnection(
            host=name,
            port=DB_PORT,
            database=db_name,
            user=db_user,
            password=password,
            network=network_name,
        )
        return env, conn

    # ------------------------------------------------------------------ ciclo di vita

    def start(self, env: Environment) -> None:
        """Avvia un container già creato (come ``docker start``)."""
        self.client.containers.get(env.container_id).start()

    def stop(self, env: Environment, timeout: int = 1) -> None:
        """RF-07: ferma il container (SIGTERM, poi SIGKILL dopo ``timeout`` secondi)."""
        try:
            self.client.containers.get(env.container_id).stop(timeout=timeout)
        except NotFound:
            pass  # già rimosso: non c'è più niente da fermare

    def attach_backend(self, env: Environment) -> None:
        """Collega il backend alla rete interna della replica, se gira in un container."""
        # self_container vuoto = backend avviato direttamente dal PC (sviluppo):
        # non c'è nessun container da collegare.
        if not self.settings.self_container or not env.network:
            return
        self.client.networks.get(env.network).connect(self.settings.self_container)

    def wait_db_ready(self, env: Environment, conn: DatabaseConnection, session: ScanSession) -> None:
        """Attende che il dump sia caricato e il server accetti connessioni TCP.

        Durante l'importazione Postgres ascolta solo sul socket locale, quindi
        ``pg_isready -h 127.0.0.1`` risponde solo quando il dump è stato caricato.
        Se il dump contiene errori il container termina: è un guasto (RF-22).
        """
        deadline = time.monotonic() + self.settings.db_ready_timeout_seconds
        container = self.client.containers.get(env.container_id)
        command = [
            "pg_isready", "-q", "-h", "127.0.0.1",
            "-p", str(conn.port), "-U", conn.user, "-d", conn.database,
        ]
        while time.monotonic() < deadline:
            # Se la replica è caduta lo scopriamo subito, senza aspettare tutto il tempo.
            self.check_health(env, exit_is_failure=True)
            try:
                # Come 'docker exec': lancia il comando DENTRO la replica.
                result = container.exec_run(command, user=str(policies.POSTGRES_UID))
                if result.exit_code == 0:  # 0 = il server accetta connessioni
                    return
            except APIError:
                # La replica si è fermata proprio tra il controllo e il comando:
                # il prossimo check_health solleverà l'errore giusto.
                pass
            session.wait(1.0)  # interrompibile dal watchdog (RF-21)
        raise EnvironmentCrashed(
            f"replica {env.name} non pronta entro {self.settings.db_ready_timeout_seconds:.0f} s"
        )

    def check_health(self, env: Environment, exit_is_failure: bool) -> dict:
        """RF-22: restituisce lo stato del container o solleva ``EnvironmentCrashed``.

        ``exit_is_failure`` è True per la replica (un database non termina mai da solo)
        e False per la sandbox (un file può finire normalmente).
        """
        # 1. Il container esiste ancora?
        try:
            container = self.client.containers.get(env.container_id)
        except NotFound as exc:
            raise EnvironmentCrashed(f"ambiente {env.name} scomparso") from exc
        state = container.attrs.get("State", {})  # la sezione "State" di 'docker inspect'

        # 2. È stato ucciso perché ha superato i 512 MB (RNF-09)?
        if state.get("OOMKilled"):
            raise EnvironmentCrashed(
                f"ambiente {env.name} terminato per memoria esaurita",
                user_message="L'ambiente di analisi ha esaurito la memoria disponibile. Scansione interrotta.",
            )

        # 3. È in uno stato anomalo?
        status = state.get("Status")
        if status in ("dead", "removing"):
            raise EnvironmentCrashed(f"ambiente {env.name} in stato {status}")

        # 4. È terminato: era previsto?
        if status == "exited":
            code = state.get("ExitCode")
            if code == 3 and env.kind is EnvironmentKind.FILE_SANDBOX:  # file non analizzato
                raise EnvironmentCrashed(
                    f"file non analizzabile in {env.name}",
                    user_message=(
                        "Questo file non può essere analizzato: non sappiamo se è sicuro. "
                        "Il formato non è supportato dal nostro ambiente Linux oppure il file è "
                        "danneggiato. Se avevi caricato anche un dump SQL, puoi ricaricarlo da solo."
                    ),
                )
            # 0 = fine normale; 137/143 = fermato da noi (SIGKILL/SIGTERM)
            if exit_is_failure or code not in (0, 137, 143):
                raise EnvironmentCrashed(f"ambiente {env.name} terminato con codice {code}")

        return {"Status": status, "ExitCode": state.get("ExitCode")}

    # ------------------------------------------------------------------ pulizia RF-20

    def destroy_scan(self, scan_id: str) -> None:
        """Rimuove tutti i container e le reti della scansione.

        È idempotente: chiamarla due volte non dà errore. Serve perché può essere
        chiamata sia dal watchdog sia dalla fine del ``with``, anche insieme.
        """
        label = f"{policies.LABEL_SCAN}={scan_id}"
        try:
            # Prima i container, poi le reti: una rete ancora in uso non si può eliminare.
            # ignore_removed: se un container sparisce durante l'elenco, si va avanti.
            containers = self.client.containers.list(
                all=True, filters={"label": label}, ignore_removed=True
            )
            for container in containers:
                self._remove_container(container)
            for network in self.client.networks.list(filters={"label": label}):
                self._remove_network(network)
        except APIError as exc:
            # Un errore di pulizia non deve nascondere il risultato della scansione:
            # si annota, e al prossimo avvio ci pensa reap_orphans().
            log.error("pulizia scansione %s incompleta: %s", scan_id, exc)

    def _remove_container(self, container) -> None:
        """Come ``docker rm -f -v``: ferma, elimina ed elimina anche i volumi anonimi."""
        try:
            container.remove(force=True, v=True)
        except NotFound:
            pass  # già eliminato
        except APIError as exc:
            # "already in progress" = lo sta già eliminando l'altro thread: va bene così.
            if "already in progress" not in str(exc):
                log.error("rimozione container %s fallita: %s", container.id[:12], exc)

    def _remove_network(self, network) -> None:
        """Scollega chi è rimasto sulla rete (di solito il backend) e la elimina."""
        try:
            network.reload()  # aggiorna l'elenco dei container collegati
            for container_id in network.attrs.get("Containers") or {}:
                try:
                    network.disconnect(container_id, force=True)
                except APIError:
                    pass  # si è già scollegato da solo
            network.remove()
        except NotFound:
            pass  # già eliminata
        except APIError as exc:
            log.error("rimozione rete %s fallita: %s", network.name, exc)