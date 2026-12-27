# Immagine della sandbox per l'analisi dei file (RF-06).
# Costruzione, dalla cartella TwinShell:
#   docker build -t twinshell/sandbox:1.0.0 ./sandbox
FROM python:3.12-slim 
# importo immagine già pronta su Docker Hub

# Senza questa variabile Python terrebbe i print in memoria e, fermando il file
# allo scadere del tempo, andrebbero persi: i log arriverebbero vuoti.
ENV PYTHONUNBUFFERED=1
# Imposta una variabile d'ambiente nel container.

# Cartella in cui l'orchestratore copia il file da analizzare (SAMPLE_DIR).
RUN mkdir -p /sandbox
#Esegue un comando durante la costruzione. Crea la cartella /sandbox, dove create_file_sandbox()
#copierà il file come /sandbox/sample

# Il runner è in sola lettura: il file analizzato non può modificarlo.
COPY runner/run.py runner/documenti.py /opt/runner/
RUN chmod 0444 /opt/runner/*.py
#Rende il runner di sola lettura per tutti. Il file appartiene a root, mentre il programma
# analizzato gira come nobody: può leggerlo, ma non modificarlo.

# Utente "nobody", senza privilegi. L'orchestratore lo impone comunque.
USER 65534:65534
#Da qui in poi si usa l'utente nobody, senza privilegi. Sta dopo i RUN perché creare cartelle
# e cambiare permessi richiede root. Anche policies.py impone lo stesso utente: è una doppia
# sicurezza di Twinshell
WORKDIR /tmp

# -I = modalità isolata: Python ignora variabili e moduli esterni.
ENTRYPOINT ["python3", "-I", "/opt/runner/run.py"]

#COSTRUZIONE (docker build) --> FROM, RUN, COPY (avviene solo una volta)
#AVVIO (docker sart) ---> ENTRYPOINT (avviene per ogni scansione)

#Il Dockerfile della sandbox parte da un Linux leggero con Python, prepara la cartella per il
#file da analizzare, ci inserisce il runner in sola lettura, passa a un utente senza
#privilegi e indica il runner come programma da avviare; l'immagine si costruisce una volta
#sola e da essa nasce un container nuovo e pulito per ogni scansione (RF-06).