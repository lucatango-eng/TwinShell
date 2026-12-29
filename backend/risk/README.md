# Calcolo del rischio (`backend/risk`)

T6, RF-17..19.

## Cosa fa
Trasforma gli eventi confermati in un verdetto: punteggio da 0 a 100, fascia ed elenco delle minacce.

eventi -> pesi -> punteggio -> fascia -> verdetto

## Regole
- Ogni evento ha un peso da 0 a 10 (Tabella 8).
- Se più tecniche confermano la stessa falla, conta solo il peso maggiore.
- Le anomalie contano una volta sola: sono indizi, non prove.
- R = 100 * (1 - prodotto di (1 - peso/10)). Esempio: 6 e 5 danno 80.
- Basso 0-39, Medio 40-69, Alto 70-100.

## Limiti
- R = 0 vuol dire "nessuna vulnerabilità rilevata tra i test eseguiti", non "sicuro".
- "Contenuto attivo" non è nella Tabella 8: il peso 6 è una scelta nostra.
- Fuga dal container (9) e connessioni esterne (8) sono nella Tabella 8, ma la sandbox non genera ancora questi eventi.

## Test
```
python -m unittest discover -s tests -p "test_risk_*.py"
```