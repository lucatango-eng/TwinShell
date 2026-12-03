#config.py rappresenta il pannello di controllo per la configurazione di TwinShell. 
# Qui vengono definite le variabili d'ambiente e i valori predefiniti che influenzano
# il comportamento del sistema. Gli altri file non decidono questi valori, li chiedono 
# direttamente a config.py.


#BLOCCO 1: Funzioni di supporto per leggere variabili d'ambiente con prefisso TWINSHELL
from __future__ import annotations
import os
from dataclasses import dataclass, field

MB = 1024 * 1024 # definizione di un megabyte in byte

def _env_int(name: str, default: int) -> int:
    return int(os.environ.get(f"TWINSHELL_{name}", default))

def _env_float(name: str, default: float) -> float:
    return float(os.environ.get(f"TWINSHELL_{name}", default))

def _env_str(name: str, default: str) -> str:
    return os.environ.get(f"TWINSHELL_{name}", default)

#BLOCCO 2: Definizione della classe Settings che contiene le impostazioni di configurazione
@dataclass(frozen=True)    #@dataclass è una classe che contiene solo dati: Python genera da solo il costruttore; frozen=True vuol dire che, una volta creata, la configurazione non si può modificare per sbaglio durante l'esecuzione.
class Settings:
#BLOCCO 3: VALORI DI CONFIGURAZIONE CON VALORI DEFINITI DAI REQUISITI FUNZIONALI E NON
    file_max_bytes: int = field(default_factory=lambda: _env_int("FILE_MAX_BYTES", 25 * MB))
    dump_max_bytes: int = field(default_factory=lambda: _env_int("DUMP_MAX_BYTES", 100 * MB))

    # RNF-05: scansioni simultanee gestite
    max_concurrent_scans: int = field(default_factory=lambda: _env_int("MAX_CONCURRENT_SCANS", 5))
    # RNF-06: finestra di osservazione del file (RF-07)
    file_observation_seconds: float = field(
        default_factory=lambda: _env_float("FILE_OBSERVATION_SECONDS", 30.0)
    )
    # RNF-07: campionamento telemetria ogni secondo (RF-13)
    telemetry_interval_seconds: float = field(
        default_factory=lambda: _env_float("TELEMETRY_INTERVAL_SECONDS", 1.0)
    )
    telemetry_buffer_size: int = field(default_factory=lambda: _env_int("TELEMETRY_BUFFER", 900))
    log_buffer_size: int = field(default_factory=lambda: _env_int("LOG_BUFFER", 500))
    # RNF-08: durata massima di una scansione (RF-21)
    scan_max_seconds: float = field(default_factory=lambda: _env_float("SCAN_MAX_SECONDS", 600.0))
    # RNF-09: limiti risorse per ambiente isolato e soglia di anomalia (RF-15)
    sandbox_cpus: float = field(default_factory=lambda: _env_float("SANDBOX_CPUS", 1.0))
    sandbox_memory_bytes: int = field(default_factory=lambda: _env_int("SANDBOX_MEMORY", 512 * MB))
    anomaly_ratio: float = field(default_factory=lambda: _env_float("ANOMALY_RATIO", 0.90))

     # Limiti aggiuntivi di hardening (non fissati dal documento: scelte di progetto)
    sandbox_pids_limit: int = field(default_factory=lambda: _env_int("SANDBOX_PIDS_LIMIT", 128)) # un file non può creare più di 128 processi
    sandbox_tmpfs_size: str = field(default_factory=lambda: _env_str("SANDBOX_TMPFS", "64m")) # un file non può usare più di 64 MB di spazio temporaneo in memoria (RAM)

    # Tempo massimo di attesa per la replica del database pronta (RF-08)
    db_ready_timeout_seconds: float = field(
        default_factory=lambda: _env_float("DB_READY_TIMEOUT", 180.0)
    )
    db_data_tmpfs_size: str = field(default_factory=lambda: _env_str("DB_TMPFS", "384m"))

    # Frequenza di controllo dello stato dei container (RF-22).
    health_check_interval_seconds: float = field(
        default_factory=lambda: _env_float("HEALTH_INTERVAL", 1.0)
    )

    # BLOCCO 4: Immagini Docker per sandbox e database. Queste immagini vengono utilizzate per creare container isolati per l'analisi dei file e per il database.
    sandbox_image: str = field(default_factory=lambda: _env_str("SANDBOX_IMAGE", "twinshell/sandbox:1.0.0"))
    #TwinShell, per ogni file da analizzare, crea un nuovo container dalla stessa immagine e alla fine lo distrugge.
    #per soddisfare RF-06
    db_image: str = field(default_factory=lambda: _env_str("DB_IMAGE", "postgres:16-alpine"))
    #È l'immagine con cui si crea la replica del database (RF-08). TwinShell crea un container con questa immagine e lo distrugge alla fine. La replica del database è necessaria per garantire che i dati siano persistenti e disponibili anche in caso di guasti o riavvii del sistema.

     # Nome del container del backend: serve per collegarlo alla rete interna della
    # replica del database. Vuoto = il backend gira fuori da Docker (sviluppo).
    self_container: str = field(default_factory=lambda: _env_str("SELF_CONTAINER", ""))

    # Directory temporanea per i file caricati (eliminati da RF-20)
    work_dir: str = field(default_factory=lambda: _env_str("WORK_DIR", "/tmp/twinshell"))

    @property
    def sandbox_nano_cpus(self) -> int:
        return int(self.sandbox_cpus * 1_000_000_000)
    #Docker non accetta "1 CPU": vuole i nano-CPU, cioè miliardesimi di CPU. Questa funzione converte (1.0 diventa 1.000.000.000)


def get_settings() -> Settings:
    return Settings()
#Crea e restituisce la configurazione