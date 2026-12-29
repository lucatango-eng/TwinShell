# Motore SQL injection (`backend/sqli`)

Parte del progetto: **Jacopo Maggiulli** — test di SQL injection sulla replica del
database (RF-09..12). Branch: `feat/sqli-engine`.

## Cosa fa

L'orchestratore (parte di un altro membro) crea una **replica isolata ed effimera** del
database a partire dal dump caricato e consegna i dati di connessione in un oggetto
`DatabaseConnection` (host, porta, database, utente, password). Questo modulo si collega a
quella replica e prova le **sei famiglie di SQL injection** previste da RF-09:

| Famiglia (`AttackFamily`) | Tecnica di conferma | Peso Tabella 8 |
|---|---|---|
| `STACKED_QUERIES` | tempo (statement aggiuntivo con `pg_sleep`) | 10 |
| `UNION_BASED` | contenuto (`UNION SELECT`) | 8 |
| `ERROR_BASED` | errore del database | 8 |
| `INLINE_QUERIES` | contenuto (sotto-query) | 7 |
| `BOOLEAN_BLIND` | contenuto (vero vs falso) | 6 |
| `TIME_BLIND` | tempo (`pg_sleep` in sotto-query) | 5 |

I pesi sono riportati **solo per riferimento**: ad assegnarli sarà il calcolo del rischio
(`RiskEvaluator`, compito T6). Questo modulo marca ogni evento con la sua
`AttackFamily`, così T6 applica il peso giusto.

## Come conferma un attacco (RF-10)

Il motore **non stima** se una richiesta "sembra" pericolosa: **confronta**. Costruisce una
query volutamente vulnerabile (input concatenato tra apici), la esegue prima con un input
innocuo (*query di controllo*) e poi con il payload, e conferma l'attacco **solo se la
replica risponde in modo diverso**:

- **contenuto** diverso (numero di righe diverso dal controllo) → union, inline, boolean;
- **errore** del database dove il controllo rispondeva normalmente → error-based;
- **ritardo** della risposta oltre una soglia → time-based e stacked (`pg_sleep`).

Così i falsi positivi tendono a zero: un attacco risulta confermato solo se la replica ha
effettivamente ceduto, non per una somiglianza sintattica.

## Su quale query si inietta (decisione di progettazione — da confermare col gruppo)

La SQL injection colpisce il modo in cui un'applicazione costruisce le query, non il
database "nudo". Qui non c'è un'applicazione bersaglio, quindi il motore **simula la query
vulnerabile**: cerca nella replica una tabella con una colonna di testo e costruisce

```
SELECT <colonna> FROM <tabella> WHERE <colonna> = '<INPUT>'
```

iniettando `<INPUT>`. Se il dump **non ha colonne di testo**, non esiste un punto di
iniezione realistico: il motore non prova nulla e **non conferma alcuna vulnerabilità**
(`run()` restituisce una lista vuota). In questo modo un dump innocuo risulta a rischio
basso, mentre un dump con dati testuali attaccabili risulta a rischio alto.

**Limite da tenere presente (e da dire all'orale).** Quando una colonna di testo esiste, la
query di prova è vulnerabile per costruzione: il motore misura *quali tecniche sono
praticabili* contro il motore SQL e lo schema della replica, non se una specifica
applicazione difesa resista. È coerente con il
modello del documento (il risultato "vale quanto la fedeltà della replica"), ma se il gruppo
vuole un verdetto più significativo si può estendere il motore perché provi anche una query
**parametrizzata** e mostri che quella resiste. Da decidere insieme.

## Contratto e integrazione

```python
events = SqlInjectionEngine(history).run(conn, session, env)
```

- `conn`: `DatabaseConnection` della replica.
- `session`: `ScanSession` dell'orchestratore. Fornisce `checkpoint()` (timeout RF-21) e
  `ensure_alive(env)` (guasto replica RF-22). Può essere `None` nei test isolati del motore.
- `env`: `Environment` della replica.
- Ritorna una lista di `DetectedEvent` (kind `SQL_INJECTION`, con `family` valorizzata).

Gli eventi vengono **restituiti**, non scritti nel record: sarà l'**integrazione (T10)** a
inoltrarli al `ScanRecord` e a passarli al calcolo del rischio (T6). Oggi `scan_runner.py` è
ancora lo stub simulato: l'aggancio del motore reale avviene in T10.

> Nota import: questo pacchetto usa import con il prefisso `backend.` (come `web/app.py`,
> che si avvia con `python -m backend.web.app`). Attenzione: `orchestrator/` e `telemetry.py`
> usano ancora import "nudi" (`from orchestrator.models ...`); in T10 vanno uniformati al
> prefisso `backend.` (vedi il TODO in `web/scan_runner.py`), altrimenti `models.py` verrebbe
> caricato due volte sotto due nomi diversi.

## Storico e prioritizzazione (RF-11, RF-12)

Dopo ogni test l'esito finisce in `AttackHistory` (file JSON persistente, fuori dalla cartella
di scansione che viene cancellata da RF-20). Prima di ogni scansione le famiglie vengono
ordinate per tasso di successo storico (`prioritized_order()`): a storico vuoto si usa
l'ordine di RF-09.

## Come provarlo in locale

```bash
pip install -r requirements.txt           # dalla radice del progetto
# un PostgreSQL di prova, ad esempio:
docker run --rm -e POSTGRES_USER=twinshell -e POSTGRES_PASSWORD= -e POSTGRES_HOST_AUTH_METHOD=trust \
  -p 5432:5432 postgres:16-alpine
python -m unittest discover -s tests -p "test_sqli_*.py"
```

I test di `payloads` e `history` non richiedono database; quelli del motore testano la logica
di conferma senza database e, se un PostgreSQL è raggiungibile, eseguono anche un collaudo
end-to-end (altrimenti si saltano da soli).

## Stato

- **Fatto** (T5): modello dati, payload delle 6 famiglie, conferma RF-10, storico e
  prioritizzazione RF-11/RF-12, motore `run(conn, session, env)`, test. Collaudato su una
  replica PostgreSQL reale.
- **Da fare** (dipende da altri): T9 end-to-end sulla replica reale creata dall'orchestratore
  (richiede T3/T4); integrazione T10 in `scan_runner.py`; pesi del rischio T6.