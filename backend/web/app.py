import os
import requests
from flask import Flask, request, render_template, redirect, make_response

# --- CONFIGURAZIONE PERCORSI E FLASK ---
# Calcoliamo il percorso assoluto della cartella frontend/templates partendo dalla posizione di questo file.
# Questo pattern evita l'errore "TemplateNotFound" se il server viene avviato da una directory diversa.
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
TEMPLATE_DIR = os.path.join(BASE_DIR, 'frontend', 'templates')

# Inizializziamo l'app Flask indicandogli dove trovare i file HTML
app = Flask(__name__, template_folder=TEMPLATE_DIR)

# --- CHIAVI E CREDENZIALI ---
# Chiave API Web pubblica del progetto Firebase (TwinShell-Auth)
FIREBASE_WEB_API_KEY = "AIzaSyB84KwOs_aJzfkxSCXq5mvccF0KvlqVvTg"

# --- ROTTE DELL'APPLICAZIONE (ROUTING) ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    # CASO 1: L'utente naviga sull'URL (richiesta GET)
    if request.method == 'GET':
        # Mostriamo semplicemente la pagina HTML statica
        return render_template('login.html')
    
    # CASO 2: L'utente preme il tasto "Accedi" nel form (richiesta POST)
    if request.method == 'POST':
        # Estraiamo i dati che il form HTML ha inviato in automatico dal browser
        email = request.form.get('email')
        password = request.form.get('password')
        
        # Costruiamo la chiamata REST verso i server di Google.
        # In questo modo rispettiamo il vincolo di progetto: il frontend non ha JS e non interagisce 
        # mai direttamente con Firebase. È il server Python che fa da intermediario (Server-to-Server).
        url = f"https://identitytoolkit.googleapis.com/v1/accounts:signInWithPassword?key={FIREBASE_WEB_API_KEY}"
        payload = {
            "email": email,
            "password": password,
            "returnSecureToken": True
        }
        
        # Eseguiamo la richiesta POST verso Firebase
        response = requests.post(url, json=payload)
        
        # Se Firebase risponde con 200 OK, le credenziali sono corrette
        if response.status_code == 200:
            data = response.json()
            id_token = data.get("idToken") # Questo è il JWT (JSON Web Token) rilasciato da Firebase
            
            # Prepariamo il reindirizzamento alla pagina protetta
            resp = make_response(redirect('/dashboard'))
            
            # SALVATAGGIO SICURO DELLA SESSIONE:
            # Inseriamo il token JWT in un cookie impostando il flag 'httponly=True'.
            # È una misura di sicurezza vitale: impedisce a qualsiasi script lato client di leggere o rubare,
            # forzandolo a viaggiare solo nelle intestazioni HTTP.
            resp.set_cookie('twinshell_session', id_token, httponly=True)
            
            return resp
        else:
            # Se Firebase restituisce un errore (es. 400), la password o l'email sono errate
            return "Errore di accesso: credenziali non valide.", 401

@app.route('/dashboard', methods=['GET', 'POST'])
def dashboard():
    # --- 1. CONTROLLO ACCESSO (RF-01) ---
    # Leggiamo il cookie HttpOnly. Se manca, l'utente non ha effettuato il login e viene rimandato indietro.
    token = request.cookies.get('twinshell_session')
    if not token:
        return redirect('/login')
        
    # --- 2. VISUALIZZAZIONE PAGINA (Richiesta GET) ---
    if request.method == 'GET':
        return render_template('dashboard.html')
        
    # --- 3. ELABORAZIONE UPLOAD (Richiesta POST) ---
    if request.method == 'POST':
        # Estraiamo gli oggetti file dalla richiesta.
        # Nota tecnica: anche se un campo file viene lasciato vuoto dall'utente, Flask crea comunque 
        # un oggetto FileStorage, ma il suo attributo '.filename' sarà una stringa vuota "".
        target_file = request.files.get('malware_file')
        sql_dump = request.files.get('sql_dump')
        
        # Verifichiamo con valori booleani (True/False) quali file sono stati effettivamente caricati
        has_file = bool(target_file and target_file.filename.strip())
        has_dump = bool(sql_dump and sql_dump.filename.strip())
        
        # VALIDAZIONE RF-04 (Input vuoto):
        # Se l'utente preme "Avvia scansione" senza aver selezionato nemmeno un file, blocchiamo tutto.
        if not has_file and not has_dump:
            return "Errore (RF-04): Devi selezionare almeno un file o un dump SQL prima di avviare la scansione.", 400
            
        # VALIDAZIONE RF-04 & RNF-01 (Controllo peso File <= 25 MB, eseguito SOLO se il file è presente):
        if has_file:
            target_file.seek(0, os.SEEK_END)  # Sposta il cursore alla fine del flusso binario per misurarlo
            file_size = target_file.tell()     # Legge la dimensione esatta in byte
            target_file.seek(0)                # Riporta il cursore all'inizio (0) per non salvare un file vuoto
            
            if file_size > 25 * 1024 * 1024:
                return "Errore (RF-04): Il file caricato supera il limite massimo di 25 MB (RNF-01).", 400
                
        # VALIDAZIONE RF-04 & RNF-02 (Controllo peso Dump SQL <= 100 MB, eseguito SOLO se il dump è presente):
        if has_dump:
            sql_dump.seek(0, os.SEEK_END)
            dump_size = sql_dump.tell()
            sql_dump.seek(0)
            
            if dump_size > 100 * 1024 * 1024:
                return "Errore (RF-04): Il dump SQL supera il limite massimo di 100 MB (RNF-02).", 400
        
        # --- 4. SALVATAGGIO TEMPORANEO SUL SERVER ---
        # Teniamo traccia di cosa abbiamo salvato per dare un riscontro preciso all'utente
        elementi_salvati = []
        
        if has_file:
            # os.makedirs garantisce che la cartella esista prima di scriverci dentro
            sample_dir = os.path.join(BASE_DIR, 'sandbox', 'samples')
            os.makedirs(sample_dir, exist_ok=True)
            target_file.save(os.path.join(sample_dir, target_file.filename))
            elementi_salvati.append(f"File: {target_file.filename}")
            
        if has_dump:
            dump_dir = os.path.join(BASE_DIR, 'tests', 'data')
            os.makedirs(dump_dir, exist_ok=True)
            sql_dump.save(os.path.join(dump_dir, sql_dump.filename))
            elementi_salvati.append(f"Dump SQL: {sql_dump.filename}")
            
        # Uniamo i nomi dei file salvati in una stringa leggibile
        riepilogo = " e ".join(elementi_salvati)
        return f"Scansione avviata! Elementi acquisiti con successo -> {riepilogo}"

# --- AVVIO DEL SERVER ---
if __name__ == '__main__':
    # debug=True permette di riavviare il server in automatico a ogni salvataggio del codice
    app.run(debug=True)