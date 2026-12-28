#TEST DEI FILE NON ANALIZZATI
#
#Un file che la sandbox non sa controllare non deve mai sembrare sicuro.
#Si avviano dalla cartella TwinShell, senza Docker, con:
#    python -m unittest discover -s tests -p "test_file_*.py" -v

import contextlib
import io
import pathlib
import sys
import tempfile
import unittest
import zipfile
from types import SimpleNamespace
from unittest import mock

RADICE = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(RADICE))
sys.path.insert(0, str(RADICE / "sandbox" / "runner"))

import documenti
import run
from backend.orchestrator.models import Environment, EnvironmentCrashed, EnvironmentKind
from backend.orchestrator.orchestrator import DockerOrchestrator


class TestFileNonAnalizzati(unittest.TestCase):

    def setUp(self):
        cartella = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(cartella.cleanup)
        self.file = pathlib.Path(cartella.name) / "prova"

    #Funzioni di supporto
    def codice_run(self, contenuto, estensione, uscita=0, errore=None):
        """Avvia run.py su un file finto. Il programma analizzato è simulato."""
        self.file.write_bytes(contenuto)
        processo = mock.Mock()
        processo.wait.return_value = uscita
        with mock.patch.object(run, "SAMPLE", str(self.file)), \
             mock.patch.dict("os.environ", {"SAMPLE_EXT": estensione}), \
             mock.patch.object(run.subprocess, "Popen", return_value=processo, side_effect=errore), \
             contextlib.redirect_stdout(io.StringIO()):
            return run.main()

    def codice_documenti(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return documenti.main(str(self.file))

    def controlla_container(self, codice, tipo=EnvironmentKind.FILE_SANDBOX):
        """Chiede all'orchestratore di controllare un container finto già terminato."""
        container = SimpleNamespace(attrs={"State": {"Status": "exited", "ExitCode": codice}})
        orchestratore = DockerOrchestrator.__new__(DockerOrchestrator)
        orchestratore.client = SimpleNamespace(containers=SimpleNamespace(get=lambda _id: container))
        ambiente = Environment("1", tipo, "abc", "prova")
        return orchestratore.check_health(ambiente, exit_is_failure=False)

    #run.py
    def test_run_exe_non_analizzato(self):
        self.assertEqual(self.codice_run(b"MZ finto", "exe"), 3)

    def test_run_programma_danneggiato(self):
        errore = OSError(8, "Exec format error")
        self.assertEqual(self.codice_run(b"\x7fELF rotto", "bin", errore=errore), 3)

    def test_run_documento_danneggiato(self):
        self.assertEqual(self.codice_run(b"PK\x03\x04 rotto", "docx", uscita=3), 3)

    def test_run_script_normale(self):
        self.assertEqual(self.codice_run(b"print('ciao')", "py"), 0)

    def test_run_script_che_esce_con_3(self):
        self.assertEqual(self.codice_run(b"exit(3)", "py", uscita=3), 0)  #è stato analizzato

    #documenti.py
    def test_documenti_file_danneggiato(self):
        self.file.write_bytes(b"PK\x03\x04 rotto")
        self.assertEqual(self.codice_documenti(), 3)

    def test_documenti_zip_non_office(self):
        with zipfile.ZipFile(self.file, "w") as z:
            z.writestr("a.txt", "ciao")
        self.assertEqual(self.codice_documenti(), 3)

    def test_documenti_word_normale(self):
        with zipfile.ZipFile(self.file, "w") as z:
            z.writestr("[Content_Types].xml", "<Types/>")
        self.assertEqual(self.codice_documenti(), 0)

    #orchestrator.py
    def test_orchestrator_avvisa_l_utente(self):
        with self.assertRaises(EnvironmentCrashed) as errore:
            self.controlla_container(3)
        messaggio = errore.exception.user_message
        self.assertIn("non può essere analizzato", messaggio)
        self.assertIn("ambiente Linux", messaggio)  #spiega il motivo
        self.assertIn("dump SQL", messaggio)  #dice che cosa si può ancora fare

    def test_orchestrator_file_analizzato(self):
        self.assertEqual(self.controlla_container(0)["ExitCode"], 0)


if __name__ == "__main__":
    unittest.main()
