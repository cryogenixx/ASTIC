from __future__ import annotations

import json
import logging
import re
from typing import Any
from urllib.parse import quote

import urllib3

from .config import settings
from .database import Database, utc_now_iso

logger = logging.getLogger(__name__)

# Official ETDA / ThaiCERT Threat Group Cards portal & synchronized MISP Galaxy Threat Actor catalog
ETDA_CARD_BASE_URL = "https://apt.etda.or.th/cgi-bin/showcard.cgi?g="
ETDA_MISP_GALAXY_URLS: tuple[str, ...] = (
    "https://apt.etda.or.th/data/tgc-actors.json",
    "https://apt.etda.or.th/misp/clusters/tgc-actors.json",
    "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/threat-actor.json",
)


def etda_card_url(actor_name: str) -> str:
    """Build direct ETDA Threat Group Cards URL for an actor name."""
    # Strip parenthetical secondary tag like 'Midnight Blizzard (APT29)' -> 'APT29' or primary name
    clean = re.sub(r"\s*\([^)]*\)\s*", "", actor_name).strip() or actor_name.strip()
    return f"{ETDA_CARD_BASE_URL}{quote(clean)}"


# Curated high-signal ETDA Threat Group Cards baseline (ensures rich offline & immediate enrichment
# even before live ETDA / MISP Galaxy sync completes).
CURATED_ETDA_ACTORS: list[dict[str, Any]] = [
    {
        "name": "Volt Typhoon",
        "aliases": ["Bronze Silhouette", "Vanguard Panda", "Insidious Taurus", "UNC3236", "Voltzite"],
        "country": "China",
        "motivation": "Espionage / Pre-positioning",
        "first_seen": "2021",
        "target_sectors": ["Critical Infrastructure", "Telecommunications", "Energy", "Government", "Transportation"],
        "target_countries": ["USA", "Guam"],
        "tools": ["KV-botnet", "Earthworm", "Fast Reverse Proxy (FRP)", "Impacket", "ntdsutil"],
        "mitre_techniques": ["T1133", "T1190", "T1078", "T1218", "T1003.003", "T1090"],
        "description": "PRC state-sponsored cyber group focusing on stealthy living-off-the-land persistence inside US critical infrastructure via SOHO routers and edge appliances.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Volt+Typhoon",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Salt Typhoon",
        "aliases": ["GhostEmperor", "FamousSparrow", "Earth Estries", "UNC2286", "Operator Panda"],
        "country": "China",
        "motivation": "Espionage",
        "first_seen": "2020",
        "target_sectors": ["Telecommunications", "Government", "Technology", "ISP"],
        "target_countries": ["USA", "Global"],
        "tools": ["Demodex", "JumbledPath", "SparrowDoor", "Cobalt Strike", "Sniffing implants"],
        "mitre_techniques": ["T1190", "T1133", "T1090", "T1552", "T1505.003"],
        "description": "PRC-linked espionage actor targeting global telecom carriers and edge routers (Cisco IOS XE, Ivanti, Palo Alto) for lawful-intercept and network traffic collection.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Salt+Typhoon",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Midnight Blizzard (APT29)",
        "aliases": ["APT29", "Cozy Bear", "Nobelium", "The Dukes", "UNC2452", "BlueBravo", "Iron Hemlock"],
        "country": "Russia",
        "motivation": "Espionage",
        "first_seen": "2008",
        "target_sectors": ["Government", "Diplomacy", "Technology", "Defense", "Think Tanks"],
        "target_countries": ["USA", "Europe", "NATO"],
        "tools": ["WellMess", "MagicWeb", "EnvyScout", "Cobalt Strike", "GraphicalNeutrino"],
        "mitre_techniques": ["T1078.004", "T1528", "T1606.002", "T1566.002", "T1195.002"],
        "description": "Russian SVR-attributed espionage group renowned for identity/OAuth/SAML abuse, password spraying, and software supply-chain operations.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=APT+29",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Fancy Bear (APT28)",
        "aliases": ["APT28", "Forest Blizzard", "Sofacy", "Pawn Storm", "Sednit", "Strontium", "BlueDelta"],
        "country": "Russia",
        "motivation": "Espionage / Influence",
        "first_seen": "2004",
        "target_sectors": ["Government", "Defense", "Energy", "Media", "Telecommunications"],
        "target_countries": ["Ukraine", "Europe", "USA", "NATO"],
        "tools": ["GooseEgg", "HeadLace", "X-Agent", "Zebrocy", "Responder"],
        "mitre_techniques": ["T1566", "T1190", "T1068", "T1078", "T1539"],
        "description": "Russian GRU Unit 26165 threat actor conducting global espionage, credential harvesting, and zero-day exploitation against government and defense targets.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=APT+28",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Sandworm",
        "aliases": ["Seashell Blizzard", "Voodoo Bear", "IRIDIUM", "APT44", "TeleBots", "Iron Viking"],
        "country": "Russia",
        "motivation": "Sabotage / Espionage",
        "first_seen": "2009",
        "target_sectors": ["Energy", "Critical Infrastructure", "Government", "Telecommunications", "Logistics"],
        "target_countries": ["Ukraine", "Europe", "USA"],
        "tools": ["Industroyer2", "CaddyWiper", "AcidRain", "Cyclops Blink", "Kapeka"],
        "mitre_techniques": ["T1190", "T1133", "T1486", "T1059.001", "T1021"],
        "description": "Russian GRU Unit 74455 destructive threat group responsible for wiper attacks, OT/ICS grid disruptions, and edge-device botnets.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Sandworm",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Lazarus Group",
        "aliases": ["Diamond Sleet", "Hidden Cobra", "Zinc", "APT38", "TraderTraitor", "Andariel", "Labyrinth Chollima"],
        "country": "North Korea",
        "motivation": "Financial Gain / Espionage",
        "first_seen": "2009",
        "target_sectors": ["Financial", "Cryptocurrency", "Defense", "Technology", "Aerospace"],
        "target_countries": ["Global", "USA", "South Korea", "Japan"],
        "tools": ["AppleJeus", "Manuscrypt", "BLINDINGCAN", "BeaverTail", "InvisibleFerret"],
        "mitre_techniques": ["T1195.002", "T1566", "T1059.007", "T1555.003", "T1041"],
        "description": "DPRK state-sponsored umbrella group conducting cryptocurrency heists, developer-targeted npm/PyPI supply chain lures, and defense espionage.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Lazarus+Group",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Kimsuky",
        "aliases": ["Emerald Sleet", "Velvet Chollima", "APT43", "Thallium", "Black Banshee"],
        "country": "North Korea",
        "motivation": "Espionage",
        "first_seen": "2012",
        "target_sectors": ["Government", "Think Tanks", "Academia", "Defense", "Media"],
        "target_countries": ["South Korea", "USA", "Japan", "Europe"],
        "tools": ["BabyShark", "AppleSeed", "ReconShark", "RandomQuery"],
        "mitre_techniques": ["T1566", "T1059.001", "T1059.005", "T1555.003"],
        "description": "DPRK reconnaissance and intelligence collection group heavily relying on spearphishing, credential theft, and browser/email harvesting.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Kimsuky",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "APT41",
        "aliases": ["Brass Typhoon", "Wicked Panda", "Barium", "Winnti", "Double Dragon", "Earth Baku"],
        "country": "China",
        "motivation": "Espionage / Financial Gain",
        "first_seen": "2012",
        "target_sectors": ["Technology", "Healthcare", "Telecommunications", "Government", "Gaming"],
        "target_countries": ["Global", "USA", "Asia", "Europe"],
        "tools": ["ShadowPad", "Winnti", "PlugX", "Cobalt Strike", "DodgeBox"],
        "mitre_techniques": ["T1190", "T1195.002", "T1505.003", "T1055", "T1071.001"],
        "description": "Prolific Chinese dual-mission group combining state espionage with financially motivated operations, rapid edge-appliance exploitation, and supply chain compromises.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=APT+41",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Mustang Panda",
        "aliases": ["Earth Preta", "Bronze President", "Stately Taurus", "HoneyMyte", "RedDelta"],
        "country": "China",
        "motivation": "Espionage",
        "first_seen": "2012",
        "target_sectors": ["Government", "NGO", "Telecommunications", "Maritime", "Diplomacy"],
        "target_countries": ["Europe", "Southeast Asia", "Global"],
        "tools": ["PlugX", "ToneShell", "PubLoad", "Cobalt Strike"],
        "mitre_techniques": ["T1566", "T1204.002", "T1027", "T1071.001"],
        "description": "PRC-aligned espionage actor known for DLL side-loading PlugX/ToneShell payloads distributed via diplomatic and geopolitical spearphishing.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Mustang+Panda",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Scattered Spider",
        "aliases": ["Octo Tempest", "UNC3944", "0ktapus", "Scatter Swine", "Muddled Libra", "Starfraud"],
        "country": "Western / English-speaking",
        "motivation": "Financial Gain / Extortion",
        "first_seen": "2022",
        "target_sectors": ["Technology", "Financial", "Hospitality", "Retail", "Telecommunications", "Aviation"],
        "target_countries": ["USA", "UK", "Canada", "Global"],
        "tools": ["AnyDesk", "ScreenConnect", "RustDesk", "Teleport", "BlackCat/ALPHV", "RansomHub", "DragonForce"],
        "mitre_techniques": ["T1566.004", "T1078.004", "T1219", "T1539", "T1486"],
        "description": "Financially motivated English-speaking threat collective specializing in IT help-desk vishing, SIM swapping, Okta/Entra ID MFA resets, RMM abuse, and cloud/VMware ESXi ransomware.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Scattered+Spider",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "ShinyHunters",
        "aliases": ["UNC5537", "Sp1d3rHunters"],
        "country": "Unknown / International",
        "motivation": "Financial Gain / Extortion",
        "first_seen": "2020",
        "target_sectors": ["Technology", "Retail", "Financial", "Telecommunications", "SaaS"],
        "target_countries": ["USA", "Global"],
        "tools": ["Infostealer logs", "Snowflake exfil scripts", "OAuth/vishing kits"],
        "mitre_techniques": ["T1078.004", "T1528", "T1566.004", "T1041"],
        "description": "Data extortion and breach broker group targeting cloud data warehouses, SaaS tenants, and enterprise databases via stolen credentials and vishing.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=ShinyHunters",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "LockBit",
        "aliases": ["LockBit 3.0", "LockBit Black", "Bitwise Spider"],
        "country": "Russia / CIS",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2019",
        "target_sectors": ["Manufacturing", "Healthcare", "Financial", "Government", "Retail"],
        "target_countries": ["Global", "USA", "Europe"],
        "tools": ["LockBit Encryptor", "StealBit", "Cobalt Strike", "AnyDesk", "Mimikatz"],
        "mitre_techniques": ["T1190", "T1133", "T1003.001", "T1219", "T1486", "T1041"],
        "description": "Major Ransomware-as-a-Service (RaaS) operation leveraging initial access brokers, edge-device exploits, and double extortion.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=LockBit",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "RansomHub",
        "aliases": ["Cyclops", "Knight"],
        "country": "Unknown / Cybercrime",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2024",
        "target_sectors": ["Healthcare", "Financial", "Critical Infrastructure", "Government", "Manufacturing"],
        "target_countries": ["USA", "Europe", "Global"],
        "tools": ["RansomHub Go/C++ Encryptor", "EDRKillShifter", "AnyDesk", "Cobalt Strike"],
        "mitre_techniques": ["T1190", "T1133", "T1562.001", "T1068", "T1219", "T1486"],
        "description": "Prolific RaaS affiliate platform targeting Windows, Linux, and ESXi using BYOVD EDR killers (EDRKillShifter) and edge appliance zero-days.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=RansomHub",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Cl0p",
        "aliases": ["Clop", "TA505", "Lace Tempest", "FIN11"],
        "country": "Russia / CIS",
        "motivation": "Financial Gain / Extortion",
        "first_seen": "2019",
        "target_sectors": ["Financial", "Healthcare", "Education", "Government", "Retail"],
        "target_countries": ["USA", "Europe", "Global"],
        "tools": ["Cl0p Ransomware", "LEMURLOOT", "TrueBot", "FlawedGrace"],
        "mitre_techniques": ["T1190", "T1505.003", "T1041", "T1486"],
        "description": "Extortion group notorious for mass zero-day exploitation of managed file transfer (MFT) appliances (MOVEit, GoAnywhere, Cleo, Accellion).",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=TA505",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Akira",
        "aliases": ["Akira Ransomware", "Akira Group", "Storm-1567", "Howling Scorpius"],
        "country": "Russia / Cybercrime",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2023",
        "target_sectors": ["Manufacturing", "Education", "Healthcare", "Financial", "Professional Services"],
        "target_countries": ["USA", "Europe", "Canada", "Australia"],
        "tools": ["Akira Encryptor", "AnyDesk", "Rclone", "Mimikatz", "BYOVD drivers"],
        "mitre_techniques": ["T1133", "T1078", "T1562.001", "T1219", "T1486"],
        "description": "Ransomware operation heavily targeting Cisco/SonicWall/Fortinet VPN appliances without MFA and deploying Windows/ESXi encryptors.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Akira",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Black Basta",
        "aliases": ["Cardinal", "Storm-1811", "Water Curupira"],
        "country": "Russia / Cybercrime",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2022",
        "target_sectors": ["Healthcare", "Manufacturing", "Financial", "Construction", "Utilities"],
        "target_countries": ["USA", "Europe", "UK", "Australia"],
        "tools": ["Black Basta Encryptor", "QakBot", "DarkGate", "Quick Assist", "AnyDesk"],
        "mitre_techniques": ["T1566.004", "T1219", "T1059.001", "T1003.001", "T1486"],
        "description": "Ransomware collective known for email-bombing + Microsoft Teams vishing lures deploying Quick Assist/RMM tools and rapid domain encryption.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Black+Basta",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Play Ransomware",
        "aliases": ["PlayCrypt", "Balloonfly"],
        "country": "Unknown / Cybercrime",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2022",
        "target_sectors": ["Government", "Manufacturing", "Retail", "Healthcare", "Logistics"],
        "target_countries": ["USA", "Europe", "Latin America"],
        "tools": ["Play Encryptor", "Grixba", "SystemBC", "Cobalt Strike", "WinSCP"],
        "mitre_techniques": ["T1190", "T1133", "T1087", "T1041", "T1486"],
        "description": "Closed ransomware group exploiting exposed edge/FortiOS/Exchange vulnerabilities and using custom Grixba reconnaissance tooling.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Play",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Qilin",
        "aliases": ["Agenda Ransomware", "Gold Feather"],
        "country": "Russia / Cybercrime",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2022",
        "target_sectors": ["Healthcare", "Education", "Financial", "Manufacturing"],
        "target_countries": ["Global", "UK", "USA", "Europe"],
        "tools": ["Qilin Rust/Go Encryptor", "Cobalt Strike", "AnyDesk", "Mimikatz"],
        "mitre_techniques": ["T1133", "T1566", "T1555.003", "T1486"],
        "description": "Ransomware-as-a-Service group conducting high-impact healthcare and enterprise intrusions with Chrome credential harvesting and Rust-based encryption.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Qilin",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "DragonForce",
        "aliases": ["DragonForce Ransomware"],
        "country": "Unknown / Cybercrime",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2023",
        "target_sectors": ["Retail", "Manufacturing", "Healthcare", "Transportation"],
        "target_countries": ["USA", "UK", "Europe", "Global"],
        "tools": ["DragonForce Encryptor (LockBit/Conti-derived)", "Cobalt Strike", "RMM tools"],
        "mitre_techniques": ["T1133", "T1078", "T1219", "T1486"],
        "description": "Ransomware cartel offering white-label RaaS infrastructure frequently leveraged in retail and enterprise extortion campaigns.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=DragonForce",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "MuddyWater",
        "aliases": ["Mango Sandstorm", "Static Kitten", "Mercury", "Seedworm", "TA450"],
        "country": "Iran",
        "motivation": "Espionage",
        "first_seen": "2017",
        "target_sectors": ["Government", "Telecommunications", "Energy", "Defense", "Aerospace"],
        "target_countries": ["Middle East", "Israel", "USA", "Europe"],
        "tools": ["Atera", "SimpleHelp", "Syncro", "ScreenConnect", "BugSleep", "PhonyC2"],
        "mitre_techniques": ["T1566", "T1219", "T1059.001", "T1071.001"],
        "description": "Iranian MOIS-linked espionage group heavily reliant on legitimate RMM tools (Atera, SimpleHelp, ScreenConnect) delivered via spearphishing.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=MuddyWater",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Charming Kitten (APT35)",
        "aliases": ["APT35", "Mint Sandstorm", "Phosphorus", "TA453", "Educated Manticore"],
        "country": "Iran",
        "motivation": "Espionage",
        "first_seen": "2014",
        "target_sectors": ["Government", "Academia", "Media", "Defense", "Critical Infrastructure"],
        "target_countries": ["USA", "Israel", "Middle East", "Europe"],
        "tools": ["BellaCiao", "CharmPower", "MediaPl", "Ngrok"],
        "mitre_techniques": ["T1566", "T1190", "T1059.001", "T1539", "T1090"],
        "description": "Iranian IRGC-attributed threat group pairing persona-based social engineering with rapid N-day exploitation of public-facing servers.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=APT+35",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "OilRig (APT34)",
        "aliases": ["APT34", "Hazel Sandstorm", "Helix Kitten", "Crambus", "Cobalt Gypsy"],
        "country": "Iran",
        "motivation": "Espionage",
        "first_seen": "2014",
        "target_sectors": ["Government", "Financial", "Energy", "Telecommunications", "Chemicals"],
        "target_countries": ["Middle East", "USA", "Global"],
        "tools": ["SideTwist", "RGDoor", "Exchange webshells", "Plink"],
        "mitre_techniques": ["T1190", "T1505.003", "T1059.001", "T1003.001", "T1071.001"],
        "description": "Iranian espionage actor targeting Middle Eastern government and energy networks via Exchange/IIS webshells and DNS/HTTP tunneling.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=OilRig",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Turla",
        "aliases": ["Secret Blizzard", "Venomous Bear", "Waterbug", "Snake", "Uroburos", "Krypton"],
        "country": "Russia",
        "motivation": "Espionage",
        "first_seen": "2004",
        "target_sectors": ["Government", "Diplomacy", "Defense", "Research"],
        "target_countries": ["Europe", "USA", "Middle East", "Central Asia"],
        "tools": ["Kazuar", "Snake", "TinyTurla", "Carbon", "Capibar"],
        "mitre_techniques": ["T1078", "T1059.001", "T1027", "T1102", "T1071.001"],
        "description": "Russian FSB Center 16 advanced espionage group known for covert C2 infrastructure hijacking, Kazuar backdoors, and long-term diplomatic intrusions.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Turla",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Gamaredon",
        "aliases": ["Aqua Blizzard", "Primitive Bear", "Actinium", "Shuckworm", "UAC-0010"],
        "country": "Russia",
        "motivation": "Espionage",
        "first_seen": "2013",
        "target_sectors": ["Government", "Defense", "Law Enforcement", "NGO"],
        "target_countries": ["Ukraine", "Europe"],
        "tools": ["Pterodo", "GammaLoad", "GammaSteel", "LNK/HTA loaders"],
        "mitre_techniques": ["T1566", "T1204.002", "T1059.005", "T1102"],
        "description": "High-tempo Russian FSB-linked espionage actor conducting persistent spearphishing and credential/document collection primarily against Ukrainian targets.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Gamaredon+Group",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "FIN7",
        "aliases": ["Sangria Tempest", "Carbon Spider", "Carbanak", "ELBRUS"],
        "country": "Russia / Eastern Europe",
        "motivation": "Financial Gain",
        "first_seen": "2015",
        "target_sectors": ["Retail", "Hospitality", "Financial", "Manufacturing", "Software"],
        "target_countries": ["USA", "Europe", "Global"],
        "tools": ["Carbanak", "DICELOADER", "POWERTRASH", "AvNeutralizer (AuKill)", "NetSupport"],
        "mitre_techniques": ["T1566", "T1059.001", "T1562.001", "T1219", "T1486"],
        "description": "Sophisticated financially motivated threat group developing custom EDR-killer drivers (AuKill), malware loaders, and ransomware partnerships.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=FIN7",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Lumma Stealer",
        "aliases": ["LummaC2"],
        "country": "Russia / Cybercrime",
        "motivation": "Financial Gain / Infostealer",
        "first_seen": "2022",
        "target_sectors": ["All Sectors", "Enterprise Users", "Cryptocurrency", "Developers"],
        "target_countries": ["Global"],
        "tools": ["LummaC2 Stealer", "ClickFix PowerShell lures", "Fake CAPTCHA pages"],
        "mitre_techniques": ["T1059.001", "T1204.002", "T1555.003", "T1539", "T1041"],
        "description": "Widely distributed Malware-as-a-Service infostealer delivered via ClickFix fake CAPTCHAs and trojanized software, harvesting browser credentials, cookies, and crypto wallets.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Lumma",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "QakBot",
        "aliases": ["Qbot", "QuakBot", "Pinkslipbot", "Storm-0324"],
        "country": "Unknown / Cybercrime",
        "motivation": "Financial Gain / Initial Access",
        "first_seen": "2007",
        "target_sectors": ["Financial", "Manufacturing", "Healthcare", "Enterprise"],
        "target_countries": ["USA", "Europe", "Global"],
        "tools": ["QakBot Loader", "Cobalt Strike"],
        "mitre_techniques": ["T1566", "T1218", "T1055", "T1071.001"],
        "description": "Initial access loader historically used to deliver Cobalt Strike and ransomware affiliates across enterprise environments.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=QakBot",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "BianLian",
        "aliases": ["BianLian Extortion"],
        "country": "Unknown / Cybercrime",
        "motivation": "Financial Gain / Extortion",
        "first_seen": "2022",
        "target_sectors": ["Healthcare", "Manufacturing", "Professional Services", "Critical Infrastructure"],
        "target_countries": ["USA", "Australia", "UK", "Europe"],
        "tools": ["Go Backdoor", "AnyDesk", "TeamViewer", "Rclone", "PowerShell"],
        "mitre_techniques": ["T1133", "T1078", "T1219", "T1041", "T1486"],
        "description": "Data-extortion threat group deploying custom Go backdoors and RMM software after initial access via exposed RDP or edge exploits.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=BianLian",
        "source": "ETDA Threat Group Cards",
    },
    {
        "name": "Medusa",
        "aliases": ["Medusa Ransomware", "Spearwing"],
        "country": "Unknown / Cybercrime",
        "motivation": "Financial Gain / Ransomware",
        "first_seen": "2021",
        "target_sectors": ["Healthcare", "Education", "Legal", "Manufacturing", "Technology"],
        "target_countries": ["USA", "Europe", "Global"],
        "tools": ["MedusaLocker", "AnyDesk", "SimpleHelp", "Rclone", "PowerShell"],
        "mitre_techniques": ["T1190", "T1566", "T1219", "T1562.001", "T1486"],
        "description": "Ransomware-as-a-Service operation highlighted in CISA/FBI joint advisories for exploiting public-facing apps and living-off-the-land RMM tools.",
        "etda_url": "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Medusa",
        "source": "ETDA Threat Group Cards",
    },
]


def _normalize_country(raw: str | None) -> str | None:
    if not raw:
        return None
    val = str(raw).strip()
    iso_map = {
        "CN": "China",
        "RU": "Russia",
        "KP": "North Korea",
        "IR": "Iran",
        "US": "USA",
        "GB": "UK",
        "VN": "Vietnam",
        "IN": "India",
        "PK": "Pakistan",
        "BY": "Belarus",
        "TR": "Turkey",
        "LB": "Lebanon",
        "PS": "Palestine",
        "SY": "Syria",
        "KR": "South Korea",
    }
    return iso_map.get(val.upper(), val)


def parse_misp_galaxy_actors(raw_bytes: bytes, *, source_label: str = "ETDA / MISP Galaxy") -> list[dict[str, Any]]:
    """Parse ETDA Threat Group Cards (`tgc-actors.json`) or MISP Galaxy `threat-actor.json` format."""
    payload = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    values = payload.get("values", [])
    if not isinstance(values, list):
        return []

    parsed: list[dict[str, Any]] = []
    for entry in values:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("value") or "").strip()
        if not name or len(name) < 2:
            continue
        meta = entry.get("meta") if isinstance(entry.get("meta"), dict) else {}
        aliases_raw = meta.get("synonyms") or []
        aliases = [
            str(a).strip()
            for a in aliases_raw
            if isinstance(a, str) and a.strip() and a.strip().lower() != name.lower()
        ][:12]

        country = _normalize_country(meta.get("country"))
        motivations = meta.get("cfr-type-of-incident") or meta.get("motivation") or []
        if isinstance(motivations, str):
            motivation = motivations.strip() or None
        elif isinstance(motivations, list) and motivations:
            motivation = " / ".join(str(m).strip() for m in motivations[:2] if m)
        else:
            motivation = None

        sectors_raw = meta.get("cfr-target-category") or meta.get("targeted-sector") or []
        target_sectors = [str(s).strip() for s in sectors_raw if isinstance(s, str) and s.strip()][:8]

        countries_raw = meta.get("cfr-suspected-victims") or meta.get("targeted-country") or []
        target_countries = [str(c).strip() for c in countries_raw if isinstance(c, str) and c.strip()][:8]

        tools_raw = meta.get("tools") or []
        tools = [str(t).strip() for t in tools_raw if isinstance(t, str) and t.strip()][:10]

        refs = meta.get("refs") or []
        etda_link = next(
            (str(r).strip() for r in refs if isinstance(r, str) and "apt.etda.or.th" in r.lower()),
            etda_card_url(name),
        )

        desc = str(entry.get("description") or "").strip()
        if len(desc) > 500:
            desc = desc[:497].rsplit(" ", 1)[0] + "..."

        parsed.append(
            {
                "name": name,
                "aliases": aliases,
                "country": country,
                "motivation": motivation,
                "first_seen": str(meta.get("first-seen") or "").strip() or None,
                "target_sectors": target_sectors,
                "target_countries": target_countries,
                "tools": tools,
                "mitre_techniques": [],
                "description": desc,
                "etda_url": etda_link,
                "source": source_label,
            }
        )
    return parsed


def seed_curated_etda_actors(db: Database) -> int:
    """Ensure curated ETDA Threat Group Cards baseline is loaded into SQLite."""
    return db.upsert_threat_actors(CURATED_ETDA_ACTORS, preserve_existing=True)


def sync_etda_threat_actors(
    db: Database,
    *,
    http: urllib3.PoolManager | None = None,
    max_actors: int = 800,
) -> int:
    """Sync live ETDA Threat Group Cards / MISP Galaxy threat actor profiles into SQLite, keeping curated baseline."""
    seed_curated_etda_actors(db)

    pool = http or urllib3.PoolManager(
        maxsize=4,
        timeout=urllib3.Timeout(connect=5.0, read=12.0),
        retries=urllib3.Retry(total=1, backoff_factor=0.3),
        headers={"User-Agent": settings.user_agent, "Accept": "application/json"},
    )

    for url in ETDA_MISP_GALAXY_URLS:
        try:
            resp = pool.request("GET", url)
            if resp.status != 200 or not resp.data:
                continue
            source_label = "ETDA Threat Group Cards" if "etda.or.th" in url else "ETDA / MISP Galaxy"
            actors = parse_misp_galaxy_actors(resp.data, source_label=source_label)
            if actors:
                count = db.upsert_threat_actors(actors[:max_actors], preserve_existing=True)
                # Re-assert curated high-signal TTPs/metadata so our flagship actor cards stay rich
                db.upsert_threat_actors(CURATED_ETDA_ACTORS, preserve_existing=False)
                db.set_meta("etda_last_sync_at", utc_now_iso())
                logger.info("Synced %d threat actor profiles from %s", count, url)
                return count
        except Exception as exc:
            logger.debug("Threat actor catalog fetch skipped for %s: %s", url, exc)
    return 0


def build_actor_matcher(actors: list[dict[str, Any]]) -> list[tuple[str, tuple[str, ...], dict[str, Any]]]:
    """Build safe word-boundary matchers for all stored ETDA threat actors & aliases."""
    entries: list[tuple[str, tuple[str, ...], dict[str, Any]]] = []
    # Short or overly generic English words that must not trigger false-positive actor attribution
    noisy_aliases = {
        "play", "snake", "carbon", "mercury", "zinc", "cobalt", "barium", "iridium", "krypton",
        "knight", "agenda", "cardinal", "medusa", "panda", "bear", "spider", "kitten", "typhoon",
        "blizzard", "sandstorm", "tempest", "sleet", "taurus", "manticore", "dragon", "shadow",
        "ghost", "phantom", "lazarus", "storm", "bronze", "iron", "gold", "silver", "red", "blue",
        "green", "black", "white", "static", "dark", "team", "group", "unit", "admin", "root",
        "wolf", "fox", "owl", "eagle", "hawk", "tiger", "lion", "viper", "cobra", "apt",
    }
    for prof in actors:
        name = str(prof.get("name") or "").strip()
        if not name:
            continue
        terms: list[str] = []
        candidates = [name, *(prof.get("aliases") or [])]
        for raw in candidates:
            term = str(raw).strip()
            low = term.lower()
            if len(low) < 4:
                continue
            if low in noisy_aliases:
                continue
            # Require multi-word or distinctive alphanumeric/hyphenated identifier (>= 5 chars or contains digit/space)
            if len(low) < 5 and not any(ch.isdigit() for ch in low):
                continue
            if low not in terms:
                terms.append(low)
        if terms:
            entries.append((name, tuple(terms), prof))
    return entries


def match_etda_actors_in_text(
    text: str,
    matcher: list[tuple[str, tuple[str, ...], dict[str, Any]]],
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Match ETDA threat actor profiles mentioned in article/cluster text using strict word boundaries."""
    if not text or not matcher:
        return []
    lowered = f" {text.lower()} "
    matched: list[dict[str, Any]] = []
    seen_names: set[str] = set()
    for canonical, terms, prof in matcher:
        if canonical in seen_names:
            continue
        for term in terms:
            if term not in lowered:
                continue
            # Word-boundary verification prevents substring false positives
            if re.search(rf"(?<![a-z0-9]){re.escape(term)}(?![a-z0-9])", lowered):
                matched.append(prof)
                seen_names.add(canonical)
                break
        if len(matched) >= limit:
            break
    return matched
