# TwinShell

Applicazione web che analizza file sospetti e database in ambienti Docker isolati e
riassume il risultato in un unico punteggio di rischio: **Basso**, **Medio** o **Alto**.

Progetto di Ingegneria del Software.

| Nome | Matricola |
|---|---|
| Pasquale Caldarazzo | 591243 |
| Jacopo Maggiulli | 595747 |
| Davide Paciolla | 594821 |
| Luca Vincenzo Tango | 596009 |

## Come funziona

1. L'utente accede e carica un file, un dump SQL oppure entrambi.
2. Il file viene analizzato in una sandbox Docker senza rete, per al massimo 30 secondi.
3. Il dump viene caricato in una replica PostgreSQL temporanea, su cui si provano sei
   famiglie di SQL injection.
4. La pagina mostra in tempo reale CPU, RAM e log, poi il punteggio e le minacce trovate.
5. Alla fine container, reti e file temporanei vengono eliminati.

## Avvio

Servono [Docker Desktop](https://www.docker.com/products/docker-desktop/) acceso e Git.

Scaricare il progetto:

```bash
git clone https://github.com/lucatango-eng/TwinShell.git
cd TwinShell
```

Costruire l'immagine della sandbox (la prima volta e quando cambia la cartella `sandbox/`):

```bash
docker build -t twinshell/sandbox:1.0.0 ./sandbox
```

Avviare l'applicazione:

```bash
docker compose up --build
```

Aprire http://127.0.0.1:5000 e accedere con l'utente dimostrativo:

- utente: `impiegato`
- password: `twinshell2026`

Per spegnere: `Ctrl+C`, poi `docker compose down`.

La prima volta serve Internet, per scaricare le immagini di Python e PostgreSQL.

## File analizzabili

| Tipo | Formati | Dimensione massima |
|---|---|---|
| Documenti | PDF, Word, Excel, PowerPoint (senza password) | 25 MB |
| Script | Python (`.py`), shell (`.sh`, `.bash`) | 25 MB |
| Programmi | eseguibili Linux | 25 MB |
| Database | dump PostgreSQL (`.sql`) | 100 MB |

I programmi Windows (`.exe`, `.bat`, `.ps1`) e gli archivi (`.zip`) non sono supportati:
la scansione viene interrotta con un avviso.

## Livelli di rischio

| Punteggio | Livello |
|---|---|
| 0 - 39 | Basso |
| 40 - 69 | Medio |
| 70 - 100 | Alto |

## Struttura del progetto

| Cartella | Contenuto |
|---|---|
| `backend/web/` | pagine web, accesso e gestione delle scansioni |
| `backend/orchestrator/` | creazione, controllo ed eliminazione dei container, telemetria |
| `backend/sqli/` | motore dei test di SQL injection |
| `backend/risk/` | calcolo del rischio |
| `frontend/` | pagine HTML e foglio di stile |
| `sandbox/` | immagine Docker in cui si analizzano i file |
| `tests/` | test automatici |
| `docs/` | suddivisione dei compiti |

## Test automatici

Serve Python 3.12 o successivo:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests
```

Il test che richiede un database PostgreSQL viene saltato se non ne trova uno.

## Limiti noti

- I test di SQL injection usano una query vulnerabile costruita apposta: mostrano quali
  tecniche funzionano sulla replica, non se l'applicazione che usa il database è sicura.
- I tentativi di connessione a Internet e di uscita dal container vengono bloccati
  dall'isolamento, ma non sono segnalati come eventi.
- PDF e documenti Office non vengono aperti: si cercano al loro interno macro, JavaScript e
  collegamenti remoti.
- Un documento Office con password non può essere controllato e può risultare a rischio Basso.
- Il backend comanda Docker tramite `docker.sock`: il prototipo va usato solo in locale.