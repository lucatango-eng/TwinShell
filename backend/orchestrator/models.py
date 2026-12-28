#Strutture dati ed eccezioni dell'orchestratore Docker

from __future__ import annotations

import time
from dataclasses import dataclass, field  
from enum import Enum



#BLOCCO 1: Definizione di variabili Enum per i nomi dei container Docker
class EnvironmentKind(str, Enum):
    FILE_SANDBOX = "file_sandbox"   # RF-06: container isolato per l'analisi dei file
    DB_REPLICA = "db_replica"       # RF-08: container isolato per la replica del database

#------------------------------------------------------------------------------------------
#BLOCCO 2: Vocabolario comune dell'orchestratore, ovvero i nomi fissi per tipi di container, stati della scansione ed eventi sospetti, usati da tutti i file e dalla Web App.
class ScanStatus(str, Enum):   #indica lo stato di una scansione
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"  #tutto regolare, il file è stato analizzato senza problemi
    FAILED = "failed"        # RF-22, un container si è fermato in modo anomalo
    TIMED_OUT = "timed_out"  # RF-21, superati i 600 secondi di scansione

class EventKind(str, Enum):   #quali eventi sospetti rileva l'orchestratore durante l'analisi dei file
    """Eventi rilevati dall'orchestratore durante l'analisi dei file. Questi eventi sono considerati sospetti e possono indicare comportamenti anomali o potenzialmente dannosi del file analizzato."""

    UNEXPECTED_PROCESS = "Avvio di processi non attesi"          # RF-14
    LOG_RESOURCE_ANOMALY = "Anomalia di log o risorse"           # RF-15
    SQL_INJECTION = "Vulnerabilità SQL injection confermata"     # RF-09, RF-10
    ACTIVE_CONTENT = "Contenuto attivo nel documento"    


class AttackFamily(str, Enum):
    """Le sei famiglie di SQL injection provate dal motore (RF-09).

    L'ordine è quello di partenza quando lo storico è vuoto (RF-12)."""

    STACKED_QUERIES = "stacked_queries"
    UNION_BASED = "union_based"
    ERROR_BASED = "error_based"
    INLINE_QUERIES = "inline_queries"
    BOOLEAN_BLIND = "boolean_blind"
    TIME_BLIND = "time_blind"

#------------------------------------------------------------------------------------------
#BLOCCO 3: Definizione di classi dataclass per rappresentare un ambiente isolato ed effimero e i dati di connessione al database.
#Non fanno niente: servono a passare informazioni in modo ordinato da una parte all'altra del codice.
@dataclass
class Environment:
    """Un ambiente isolato ed effimero, creato per una sola scansione."""
    #Environment è la carta d'identità di un container creato dall'orchestratore: di chi è, che tipo è, come si chiama.

    scan_id: str
    kind: EnvironmentKind
    container_id: str
    name: str
    network: str | None = None
    created_at: float = field(default_factory=time.time)


@dataclass
class DatabaseConnection:
    """Dati con cui il motore SQLi raggiunge la replica sulla rete interna."""
    #contiene le istruzioni per raggiungere la replica del database: indirizzo, porta, utente e password.

    host: str
    port: int
    database: str
    user: str
    password: str
    network: str
#------------------------------------------------------------------------------------------
    #BLOCCO 4: Definisce i tre tipi di dati che l'orchestratore raccoglie mentre avvia un container
@dataclass
class TelemetrySample:    #ogni secondo orchestratore chiede quanta CPU e RAM sta usando il container
        """Campione di telemetria (RF-13). cpu_percent è relativo al limite vCPU."""
        
        timestamp: float  #quando ha fatto la misurazione, in secondi dal 1970
        environment: str  #quale container sta considerando
        cpu_percent: float #CPU percentuale usata dal container, rispetto al limite di 1 vCPU stabilito prima
        memory_bytes: int #RAM usata dal container, in byte
        memory_limit_bytes: int #RAM massima disponibile per il container, in byte
        
        @property  #Con @property la percentuale non viene mai salvata: è sempre ricavata dagli altri due campi, quindi non può essere sbagliata.
        def memory_percent(self) -> float:       #calcola la percentuale di RAM usata rispetto al limite massimo disponibile
                if not self.memory_limit_bytes:
                    return 0.0
                return 100.0 * self.memory_bytes / self.memory_limit_bytes   #percentuale = 100 × RAM usata / RAM massima
        
        def to_dict(self) -> dict:    #Serve a trasformare un oggetto Python in un dizionario semplice, cioè nel formato che si può convertire in JSON e mandare alla Web App. Ci servirà negli altri file, quando orchestratore raccoglie i dati di telemetria e li manda alla Web App
                return {
                    "timestamp": self.timestamp,
                    "environment": self.environment,
                    "cpu_percent": round(self.cpu_percent, 2),
                    "memory_bytes": self.memory_bytes,
                    "memory_limit_bytes": self.memory_limit_bytes,
                    "memory_percent": round(self.memory_percent, 2),
                }
@dataclass
class LogLine:  #ogni volta che orchestratore riceve un messaggio di log da un container, lo salva in un oggetto LogLine e lo manda alla Web App
    timestamp: float
    environment: str
    text: str

    def to_dict(self) -> dict:
        return {"timestamp": self.timestamp, "environment": self.environment, "text": self.text}


@dataclass #Quando l'orchestratore riconosce un comportamento sospetto, crea un DetectedEvent:
class DetectedEvent:
    kind: EventKind
    area: str  # "File" | "Database"
    detail: str
    timestamp: float = field(default_factory=time.time)
    family: AttackFamily | None = None  # solo per gli eventi SQL injection (RF-09)

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.name,
            "label": self.kind.value,
            "area": self.area,
            "detail": self.detail,
            "timestamp": self.timestamp,
            "family": self.family.value if self.family is not None else None,
        }

#-------------------------------------------------------------------------------------
#  BLOCCO 5: ERRORI E ECCEZIONI DELL'ORCHESTRATORE
#con questo blocco definisco le eccezioni particolari, oltre quelle predefinite di Python, che l'orchestratore può sollevare quando qualcosa va storto. 
#Tutte le eccezioni ereditano da OrchestratorError, che a sua volta eredita da Exception. In questo modo posso catturare tutte le eccezioni dell'orchestratore con un solo except OrchestratorError.
#Rispetto anche il RU-03, che dice che l'orchestratore deve restituire un messaggio comprensibile all'impiegato quando qualcosa va storto. Per questo motivo, ogni eccezione ha un attributo user_message, che contiene il messaggio da mostrare all'utente. Se l'eccezione viene sollevata senza specificare un messaggio, user_message contiene un messaggio generico.
class OrchestratorError(Exception):
    """Errore generico mostrato all'utente con un messaggio comprensibile."""

    user_message = "Si è verificato un errore durante l'analisi."

    def __init__(self, detail: str = "", user_message: str | None = None):
        super().__init__(detail or self.user_message)
        if user_message:
            self.user_message = user_message


class CapacityExceeded(OrchestratorError):   #RNF-05, già 5 scansioni in corso, non ne accetta altre. RF-20
    user_message = "Troppe scansioni in corso: riprova tra qualche istante."


class EnvironmentCrashed(OrchestratorError):   #RF22, un container sparisce, esaurisce la memoria o si chiude con errore
    """RF-22: un ambiente isolato si è arrestato in modo imprevisto."""

    user_message = "L'ambiente di analisi si è arrestato in modo imprevisto. Scansione interrotta."


class ScanTimeout(OrchestratorError):  #RF21, la scansione supera i 600 s
    """RF-21: superata la durata massima della scansione (+ RNF-08)."""

    user_message = "L'analisi ha superato il tempo massimo consentito ed è stata interrotta."


class InvalidInput(OrchestratorError): #il file supera 25 MB o il dump 100 MB
    """RF-04: input oltre i limiti di RNF-01/RNF-02."""


        