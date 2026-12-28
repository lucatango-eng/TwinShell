#TEST DEL CALCOLO DEL RISCHIO (RF-17, RF-18, RF-19)
#
#Si avviano dalla cartella TwinShell con:
#    python -m unittest discover -s tests -p "test_risk_*.py" -v

import unittest

from backend.orchestrator.models import AttackFamily, DetectedEvent, EventKind
from backend.risk.evaluator import calcola_fascia, calcola_punteggio, valuta_rischio


#Funzioni di supporto: creano eventi finti, senza avviare Docker
def evento_file(tipo):
    return DetectedEvent(tipo, "File", "prova")


def evento_sql(famiglia):
    return DetectedEvent(EventKind.SQL_INJECTION, "Database", "prova", family=famiglia)


class TestRischio(unittest.TestCase):

    def test_senza_rischio(self):
        self.assertEqual(valuta_rischio([]), {"score": 0, "level": "Basso", "threats": []})

    def test_esempio_del_documento(self):
        self.assertEqual(calcola_punteggio([6, 5]), 80)

    def test_arrotondamento(self):
        self.assertEqual(calcola_punteggio([5, 5, 7]), 93)  #92.5 si arrotonda per eccesso

    def test_confini_delle_fasce(self):
        self.assertEqual(calcola_fascia(39), "Basso")
        self.assertEqual(calcola_fascia(40), "Medio")
        self.assertEqual(calcola_fascia(69), "Medio")
        self.assertEqual(calcola_fascia(70), "Alto")

    def test_processo_non_atteso(self):
        verdetto = valuta_rischio([evento_file(EventKind.UNEXPECTED_PROCESS)])
        self.assertEqual(verdetto["score"], 70)
        self.assertEqual(verdetto["level"], "Alto")

    def test_anomalie_contate_una_volta(self):
        anomalia = evento_file(EventKind.LOG_RESOURCE_ANOMALY)
        self.assertEqual(valuta_rischio([anomalia, anomalia])["score"], 30)

    def test_stessa_falla_conta_il_peso_maggiore(self):
        eventi = [evento_sql(AttackFamily.TIME_BLIND), evento_sql(AttackFamily.BOOLEAN_BLIND)]
        self.assertEqual(valuta_rischio(eventi)["score"], 60)

    def test_file_e_database_insieme(self):
        eventi = [evento_file(EventKind.LOG_RESOURCE_ANOMALY), evento_sql(AttackFamily.TIME_BLIND)]
        self.assertEqual(valuta_rischio(eventi)["score"], 65)


if __name__ == "__main__":
    unittest.main()