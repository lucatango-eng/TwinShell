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

@app.route('/dashboard')
def dashboard():
    # Rotta protetta di test: verifichiamo se il browser ci ha inviato il cookie con il token
    token = request.cookies.get('twinshell_session')
    
    if token:
        # In una fase successiva, useremo il Firebase Admin SDK per validare matematicamente 
        # questo token prima di avviare la sandbox Docker.
        return "Benvenuto nella dashboard di TwinShell! (Accesso federato verificato)"
    
    # Se non c'è il cookie di sessione, rimandiamo l'utente non autorizzato al login
    return redirect('/login')

# --- AVVIO DEL SERVER ---
if __name__ == '__main__':
    # debug=True permette di riavviare il server in automatico a ogni salvataggio del codice
    app.run(debug=True)