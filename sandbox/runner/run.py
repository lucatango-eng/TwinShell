#Runner della sandbox TwinShell (RF-06, RF-07).

#È il primo programma che parte nel container. Esegue /sandbox/sample per al massimo
#OBSERVATION_SECONDS secondi (RNF-06). L'orchestratore applica comunque lo stesso limite
#dall'esterno con "docker stop".#

#Codici di uscita: 0 = analisi regolare, qualunque sia l'esito del file;
#3 = il file non è stato analizzato (formato non supportato o danneggiato);
#gli altri = guasto dell'ambiente (RF-22).

#run.py è il "portiere": guarda che tipo di file è arrivato e decide a chi mandarlo.


import os
import signal
import subprocess
import sys

SAMPLE = "/sandbox/sample"
CONTROLLO_DOCUMENTI = "/opt/runner/documenti.py"


def scrivi(testo: str) -> None: #Stampa un messaggio con davanti [twinshell], per distinguerlo da quello che scrive il file analizzato.
    """Il prefisso distingue i messaggi del runner da quelli del file analizzato."""
    print(f"[twinshell] {testo}", flush=True)


def scegli_comando(estensione: str) -> list[str] | None: #Legge i primi 1024 byte e "fa le domande"
    """Decide come analizzare il file, o None se il formato non è supportato."""
    with open(SAMPLE, "rb") as f:
        inizio = f.read(1024)

    # Prima il contenuto: l'estensione può essere falsa, i primi byte molto meno.
    if inizio.startswith(b"\x7fELF"):  # programma compilato per Linux
        return [SAMPLE]
    if inizio.startswith(b"#!"):  # script che dichiara il proprio interprete
        prima_riga = inizio.split(b"\n", 1)[0]
        return ["python3", SAMPLE] if b"python" in prima_riga else ["bash", SAMPLE]

    # Poi l'estensione originale, già ripulita da safe_extension() in policies.py.
    if estensione == "py":
        return ["python3", SAMPLE]
    if estensione in ("sh", "bash"):
        return ["bash", SAMPLE]

    # Infine PDF, Office recente (è uno zip) e Office fino al 2003: non si eseguono, si
    # controllano. Stanno dopo gli script, che potrebbero contenere apposta "%PDF-".
    # Un processo separato: se un documento lo blocca, vale lo stesso limite di tempo.
    if b"%PDF-" in inizio or inizio.startswith((b"PK\x03\x04", b"\xd0\xcf\x11\xe0")):
        return ["python3", "-I", CONTROLLO_DOCUMENTI, SAMPLE]
    return None


def main() -> int:
    if not os.path.isfile(SAMPLE):
        scrivi("file da analizzare assente") #Se il file non c'è, esce con codice 2: è un guasto nostro (RF-22).
        return 2  # guasto: l'orchestratore non ha copiato il file

    secondi = float(os.environ.get("OBSERVATION_SECONDS", "30")) #Legge da policies.py i secondi di osservazione e l'estensione.
    comando = scegli_comando(os.environ.get("SAMPLE_EXT", ""))
    if comando is None:
        scrivi("formato non analizzabile")
        return 3

    scrivi(f"avvio analisi (max {secondi:.0f} s)")
    try:
        # start_new_session: il file e i processi che avvia formano un gruppo unico,
        # che allo scadere si può terminare tutto insieme.
        processo = subprocess.Popen(comando, cwd="/tmp", start_new_session=True)
    except OSError as errore:
        # Programma danneggiato o per un altro processore: è un problema del file,
        # non un guasto della sandbox.
        scrivi(f"il file non può essere avviato: {errore.strerror}")
        return 3

    try:
        codice = processo.wait(timeout=secondi)
        scrivi(f"analisi terminata con codice {codice}")
        if CONTROLLO_DOCUMENTI in comando and codice == 3:
            return 3
    except subprocess.TimeoutExpired:
        os.killpg(processo.pid, signal.SIGKILL)
        processo.wait()
        scrivi("tempo di osservazione scaduto: analisi interrotta")
    return 0


if __name__ == "__main__":
    sys.exit(main())
