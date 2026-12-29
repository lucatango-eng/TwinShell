#CALCOLO DEL RISCHIO (RF-17, RF-18, RF-19)
#
#Riceve gli eventi confermati, dà un peso a ognuno e restituisce punteggio, fascia e minacce.
#Si parte da valuta_rischio (BLOCCO 5), chiamata da backend/web/scan_runner.py.

from __future__ import annotations

from decimal import ROUND_HALF_UP, Decimal

from backend.orchestrator.models import AttackFamily, DetectedEvent, EventKind


#BLOCCO 1: FORMULA DEL PUNTEGGIO (RF-17)
def calcola_punteggio(pesi: list[int]) -> int:
    """R = round(100 * (1 - prodotto di (1 - w/10))), con w peso da 0 a 10."""
    parte_sicura = Decimal(1)  #si parte da 1: nessun evento, tutto sicuro
    for peso in pesi:
        parte_sicura *= 1 - Decimal(peso) / 10  #ogni evento ne toglie una parte
    rischio = 100 * (1 - parte_sicura)
    #Decimal e ROUND_HALF_UP: round() di Python porterebbe 92.5 a 92 invece che a 93
    return int(rischio.quantize(Decimal(1), rounding=ROUND_HALF_UP))


#BLOCCO 2: FASCIA DI RISCHIO (RF-18)
def calcola_fascia(punteggio: int) -> str:
    """Basso da 0 a 39, Medio da 40 a 69, Alto da 70 a 100."""
    if punteggio >= 70:
        return "Alto"
    if punteggio >= 40:
        return "Medio"
    return "Basso"


#BLOCCO 3: PESI DEGLI EVENTI (Tabella 8 del documento)
PESI_FILE = {
    EventKind.UNEXPECTED_PROCESS: 7,    #tipico di un malware
    EventKind.ACTIVE_CONTENT: 6,        #non è nella Tabella 8: provvisorio, da confermare col gruppo
    EventKind.LOG_RESOURCE_ANOMALY: 3,  #segnale non confermato
}

PESI_DATABASE = {
    AttackFamily.STACKED_QUERIES: 10,  #esegue istruzioni arbitrarie
    AttackFamily.UNION_BASED: 8,       #estrae i dati direttamente
    AttackFamily.ERROR_BASED: 8,       #estrae i dati direttamente
    AttackFamily.INLINE_QUERIES: 7,    #legge o manipola con una sotto-query
    AttackFamily.BOOLEAN_BLIND: 6,     #richiede molte query
    AttackFamily.TIME_BLIND: 5,        #molto lenta
}


#BLOCCO 4: REGOLE PER CONTARE GLI EVENTI (RF-17)
def pesi_da_contare(eventi: list[DetectedEvent]) -> list[int]:
    """Sceglie quali pesi entrano nella formula."""
    pesi = []
    pesi_sqli = []
    anomalia_contata = False
    for evento in eventi:
        if evento.kind == EventKind.SQL_INJECTION:
            pesi_sqli.append(PESI_DATABASE[evento.family])
        elif evento.kind == EventKind.LOG_RESOURCE_ANOMALY:
            if not anomalia_contata:  #le anomalie contano al massimo una volta
                pesi.append(PESI_FILE[evento.kind])
                anomalia_contata = True
        else:
            pesi.append(PESI_FILE[evento.kind])
    if pesi_sqli:  #gli attacchi colpiscono la stessa query: conta solo il più grave
        pesi.append(max(pesi_sqli))
    return pesi


#BLOCCO 5: VERDETTO FINALE (RF-17, RF-18, RF-19)
def valuta_rischio(eventi: list[DetectedEvent]) -> dict:
    """Trasforma gli eventi nel verdetto mostrato dalla pagina web."""
    punteggio = calcola_punteggio(pesi_da_contare(eventi))
    return {
        "score": punteggio,
        "level": calcola_fascia(punteggio),
        "threats": [f"{e.kind.value} ({e.area}): {e.detail}" for e in eventi],
    }