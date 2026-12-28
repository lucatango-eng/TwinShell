"""Interfaccia web di TwinShell: corrisponde alla classe WebApp del diagramma UML.

Riceve le richieste del browser, controlla accesso (RF-01) e input (RF-04), acquisisce i
file (RF-02, RF-03) e sceglie la pagina da mostrare. Non analizza nulla: affida i file a
ScanManager, che esegue la scansione in background. L'orchestratore reale verrà collegato
in backend/web/scan_runner.py (T10): questo file non dovrà cambiare.

    Operazione UML     Funzione in questo file
    submitInput        dashboard(), ramo POST
    validateInput      controlla_upload()

AVVIO: sempre dalla cartella principale del progetto (TwinShell/), con
    python -m backend.web.app
    
L'opzione -m fa cercare i moduli a partire da TwinShell/, quindi
"from backend.config import ..." funziona. Con "python backend/web/app.py"
Python cercherebbe dentro backend/web/ e non troverebbe il pacchetto backend.
"""
from __future__ import annotations

import os
import shutil
import uuid
from pathlib import Path

from flask import Flask, redirect, render_template, request, url_for
from werkzeug.datastructures import FileStorage
from werkzeug.utils import secure_filename

from backend.config import MB, get_settings
from backend.orchestrator.models import CapacityExceeded
from backend.web.auth import crea_auth_manager
from backend.web.scan_manager import ScanManager

# --- CONFIGURAZIONE ---
# Percorsi assoluti: i template si trovano da qualunque cartella parta il server.
BASE_DIR = Path(__file__).resolve().parents[2]
FRONTEND_DIR = BASE_DIR / "frontend"

COOKIE_SESSIONE = "twinshell_session"
# Una richiesta contiene anche intestazioni e separatori dei campi, non solo i file.
MARGINE_FORM_BYTES = 1 * MB

# I limiti (RNF-01, RNF-02) e la cartella di lavoro si decidono solo in config.py:
# un valore scritto anche qui, prima o poi, sarebbe diverso dall'originale.
settings = get_settings()
auth_manager = crea_auth_manager()
scan_manager = ScanManager(settings)

app = Flask(
    __name__,
    template_folder=str(FRONTEND_DIR / "templates"),
    static_folder=str(FRONTEND_DIR / "static"),
    static_url_path="/static",
)
# Prima barriera di RF-04: oltre questa soglia Flask rifiuta la richiesta senza leggerne i
# campi (413). Vale per il totale: il limite del singolo file lo applica controlla_upload().
app.config["MAX_CONTENT_LENGTH"] = (
    settings.file_max_bytes + settings.dump_max_bytes + MARGINE_FORM_BYTES
)


# --- FUNZIONI DI SUPPORTO ---
def in_mb(byte: int) -> str:
    return f"{byte / MB:g} MB"


def utente_corrente():
    # Avere il cookie non basta: conta che il server riconosca il token e che non sia scaduto.
    return auth_manager.get_user(request.cookies.get(COOKIE_SESSIONE))


def mostra_dashboard(user, error=None):
    """Unico punto in cui si prepara la dashboard: ogni errore passa da qui.

    Così le scansioni recenti restano visibili anche quando un upload viene rifiutato.
    """
    return render_template(
        "dashboard.html",
        username=user.username,
        error=error,
        recent_scans=scan_manager.elenco_utente(user.user_id),
        file_max=in_mb(settings.file_max_bytes),
        dump_max=in_mb(settings.dump_max_bytes),
    )


def file_scelto(campo: str) -> FileStorage | None:
    """Restituisce il file del campo, o None se l'utente non ha scelto nulla."""
    # Un campo lasciato vuoto arriva comunque, ma con il nome vuoto.
    upload = request.files.get(campo)
    if upload is None or not (upload.filename or "").strip():
        return None
    return upload


def dimensione(upload: FileStorage) -> int:
    """Misura i byte ricevuti davvero (RNF-01, RNF-02).

    Il client può dichiarare una dimensione falsa, quindi si misura il flusso: ci si
    sposta alla fine e si legge la posizione, senza caricare il file in memoria.
    """
    upload.stream.seek(0, os.SEEK_END)
    byte = upload.stream.tell()
    upload.stream.seek(0)  # Si torna all'inizio, altrimenti salveremmo un file vuoto.
    return byte


def controlla_upload(campione: FileStorage | None, dump: FileStorage | None) -> str | None:
    """Applica RF-04 (validateInput) e restituisce l'errore, o None se va tutto bene.

    Controlla e basta, senza salvare: così un input non valido non lascia tracce su disco.
    """
    if campione is None and dump is None:
        return "Seleziona almeno un file o un dump SQL prima di avviare la scansione."
    if campione and dimensione(campione) > settings.file_max_bytes:
        return f"Il file sospetto supera il limite di {in_mb(settings.file_max_bytes)}."
    # L'attributo accept nel form si aggira facilmente: il controllo che conta è questo.
    # Riguarda solo il nome, perciò il contenuto del dump resta comunque non fidato.
    if dump and not dump.filename.strip().lower().endswith(".sql"):
        return "Il dump del database deve essere un file con estensione .sql."
    if dump and dimensione(dump) > settings.dump_max_bytes:
        return f"Il dump SQL supera il limite di {in_mb(settings.dump_max_bytes)}."
    return None


def salva_upload(upload: FileStorage, cartella: Path, nome_di_riserva: str) -> Path:
    """Salva il file nella cartella e restituisce il percorso, che serve alla scansione."""
    # Contromisura al path traversal: il nome arriva dall'utente, e "../../app.py"
    # potrebbe uscire dalla cartella e sovrascrivere i nostri file.
    nome = secure_filename(upload.filename)
    # secure_filename elimina i caratteri non latini: di "数据.sql" resterebbe solo "sql".
    # Se l'estensione è andata persa, usiamo il nome di riserva.
    if not nome or Path(nome).suffix != Path(upload.filename.strip()).suffix:
        nome = nome_di_riserva
    cartella.mkdir(parents=True)
    percorso = cartella / nome
    upload.save(percorso)
    return percorso


def nome_di_scansione(nome: str) -> bool:
    """Dice se il nome è un UUID scritto come quelli creati da dashboard()."""
    try:
        return str(uuid.UUID(nome)) == nome
    except ValueError:
        return False


def elimina_cartelle_residue() -> None:
    """Elimina i file rimasti da scansioni interrotte dallo spegnimento del server (RF-20).

    Di norma li elimina ScanManager a fine scansione, ma se il server si ferma prima il suo
    thread muore senza poterlo fare. All'avvio nessuna scansione è in corso, quindi ogni
    cartella trovata è un residuo.
    """
    work_dir = Path(settings.work_dir)
    if not work_dir.is_dir():
        return  # Primo avvio: la cartella nasce con la prima scansione.
    for cartella in work_dir.iterdir():
        # Si toccano solo le cartelle create da noi: se TWINSHELL_WORK_DIR indicasse per
        # errore una cartella personale, svuotarla tutta cancellerebbe i file dell'utente.
        if not (cartella.is_dir() and nome_di_scansione(cartella.name)):
            continue
        shutil.rmtree(cartella, ignore_errors=True)
        if cartella.exists():
            app.logger.warning("Residuo non eliminato del tutto: %s", cartella)
        else:
            app.logger.warning("Eliminato il residuo di una scansione interrotta: %s", cartella)


# --- ROTTE ---
@app.get("/")
def index():
    return redirect(url_for("dashboard" if utente_corrente() else "login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        if utente_corrente():
            return redirect(url_for("dashboard"))
        return render_template("login.html")

    username = request.form.get("username", "")
    token = auth_manager.login(username, request.form.get("password", ""))
    if token is None:
        # Messaggio volutamente generico: dire quale dei due dati è sbagliato
        # confermerebbe a un estraneo che quell'utente esiste.
        errore = "Nome utente o password non corretti."
        return render_template("login.html", error=errore, username=username), 401

    # Se il browser aveva già una sessione, quella vecchia non deve restare valida.
    auth_manager.logout(request.cookies.get(COOKIE_SESSIONE))

    risposta = redirect(url_for("dashboard"))
    risposta.set_cookie(
        COOKIE_SESSIONE,
        token,
        max_age=auth_manager.session_timeout,
        httponly=True,  # Anche con un attacco XSS, uno script non può leggere il token.
        samesite="Lax",  # Altri siti non possono inviare form a nome dell'utente (CSRF).
        # Niente secure=True: in locale usiamo HTTP. In produzione, con HTTPS, va aggiunto.
    )
    return risposta


@app.post("/logout")
def logout():
    # Solo POST: GET non deve cambiare lo stato del server. Basterebbe un link, o il
    # precaricamento di una pagina, per disconnettere l'utente.
    # Prima si annulla la sessione sul server: togliere solo il cookie non basterebbe,
    # perché una copia del token resterebbe valida.
    auth_manager.logout(request.cookies.get(COOKIE_SESSIONE))
    risposta = redirect(url_for("login"))
    risposta.delete_cookie(COOKIE_SESSIONE, httponly=True, samesite="Lax")
    return risposta


@app.route("/dashboard", methods=["GET", "POST"])
def dashboard():
    # RF-01: il controllo viene prima di tutto, così chi non è autenticato viene
    # respinto prima che il server elabori i suoi file.
    user = utente_corrente()
    if user is None:
        return redirect(url_for("login"))
    if request.method == "GET":
        return mostra_dashboard(user)

    # Da qui in poi è submitInput. RF-05: si leggono solo i due file (RF-02, RF-03). Eventuali
    # parametri tecnici aggiunti a mano alla richiesta vengono ignorati.
    campione = file_scelto("malware_file")
    dump = file_scelto("sql_dump")

    # Prima si controlla tutto, poi si salva: niente file a metà se uno dei due non va bene.
    errore = controlla_upload(campione, dump)
    if errore:
        return mostra_dashboard(user, error=errore), 400

    # Una cartella UUID per scansione: con più scansioni insieme (RNF-05) due file omonimi non
    # si sovrascrivono, e per la pulizia (RF-20) basta eliminare una sola cartella.
    cartella_scansione = Path(settings.work_dir) / str(uuid.uuid4())
    file_path = dump_path = None
    try:
        # Sottocartelle separate, perché i due file potrebbero avere lo stesso nome.
        if campione:
            file_path = salva_upload(campione, cartella_scansione / "file", "file_sospetto")
        if dump:
            dump_path = salva_upload(dump, cartella_scansione / "dump", "dump.sql")
    except OSError:
        # Per esempio disco pieno, permessi mancanti o blocco dell'antivirus. Il dettaglio
        # va nel log e non nella pagina, perché rivelerebbe i percorsi del server.
        app.logger.exception("Salvataggio degli upload non riuscito")
        shutil.rmtree(cartella_scansione, ignore_errors=True)
        errore = "Non è stato possibile salvare i file sul server. Riprova."
        return mostra_dashboard(user, error=errore), 500

    nomi = [f.filename for f in (campione, dump) if f]
    try:
        record = scan_manager.avvia_scansione(
            user.user_id, cartella_scansione, file_path, dump_path, nomi
        )
    except CapacityExceeded as exc:
        # RNF-05: la scansione non è partita, quindi la pulizia (RF-20) tocca a noi. Negli
        # altri casi la cartella la elimina ScanManager a fine scansione.
        shutil.rmtree(cartella_scansione, ignore_errors=True)
        return mostra_dashboard(user, error=exc.user_message), 429

    # Post/Redirect/Get: il browser passa a una pagina GET, che può aggiornarsi da sola senza
    # inviare di nuovo i file e avviare una seconda scansione.
    return redirect(url_for("pagina_scansione", scan_id=record.scan_id))


@app.get("/scan/<scan_id>")
def pagina_scansione(scan_id):
    user = utente_corrente()
    if user is None:
        return redirect(url_for("login"))

    # RF-01: conoscere l'indirizzo non basta, la scansione deve essere di questo utente.
    record = scan_manager.ottieni(scan_id, user.user_id)
    if record is None:
        errore = "Scansione non trovata. Avviane una nuova o aprine una dall'elenco."
        return mostra_dashboard(user, error=errore), 404
    return render_template("scan.html", username=user.username, scan=record.snapshot())


# --- GESTIONE ERRORI E SICUREZZA ---
@app.errorhandler(413)
def richiesta_troppo_grande(_errore):
    user = utente_corrente()
    if user is None:
        return render_template("login.html", error="Richiesta troppo grande."), 413
    errore = (
        f"I file inviati sono troppo grandi: massimo {in_mb(settings.file_max_bytes)} per il "
        f"file sospetto e {in_mb(settings.dump_max_bytes)} per il dump SQL."
    )
    return mostra_dashboard(user, error=errore), 413


@app.after_request
def intestazioni_di_sicurezza(risposta):
    # Il browser rifiuta qualsiasi script: il vincolo "zero JavaScript" diventa una difesa
    # contro l'XSS. 'self' ammette solo risorse nostre, compresi foglio di stile e logo.
    risposta.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'none'; form-action 'self'; frame-ancestors 'self'"
    )
    # Il browser deve fidarsi del tipo dichiarato, senza indovinarlo dal contenuto.
    risposta.headers["X-Content-Type-Options"] = "nosniff"
    if request.endpoint != "static":
        # Dopo il logout, il tasto "Indietro" non deve mostrare la dashboard salvata.
        risposta.headers["Cache-Control"] = "no-store"
    return risposta


# --- AVVIO DEL SERVER ---
if __name__ == "__main__":
    # Qui e non all'inizio del file: importare app.py, per esempio in un test, non deve
    # cancellare nulla.
    elimina_cartelle_residue()
    # 127.0.0.1: il server risponde solo a questo computer, non al resto della rete.
    # Il debug è spento di norma: la sua console permette di eseguire codice sul server.
    # Per attivarlo mentre si sviluppa: TWINSHELL_DEBUG=1
    host = os.environ.get("TWINSHELL_HOST", "127.0.0.1")
    app.run(host=host, port=5000, debug=os.environ.get("TWINSHELL_DEBUG") == "1")
