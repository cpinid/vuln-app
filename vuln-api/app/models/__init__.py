from .userModel import User
from .userInteractionModel import UserInteraction
from .vulnerabilityHistory import VulnerabilityHistory
from .wazuhVulnerabilityModel import WazuhVulnerability
from .wazuhConnection import WazuhConnection
# Importar estos modelos registra sus tablas en Base.metadata, para que
# create_all pueda crear agents y agent_groups durante el arranque del backend.
from .agentModel import WazuhAgent
from .wazuhGroupModel import WazuhGroup
from .timelineCacheRecord import TimelineCacheRecord
