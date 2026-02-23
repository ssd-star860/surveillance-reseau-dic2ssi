# Infrastructure de Surveillance Réseau — Laboratoire DIC-2-SSI

**École Supérieure Polytechnique de Dakar | Département Génie Informatique**  
**Module : Introduction à la Sécurité des Systèmes d'Information**  
**Auteurs : Ndeye Aita SECK & Salimata Sene DIOP | Superviseur : Dr. FALL**  
**Année académique : 2025-2026**

---

## 1. Introduction

Ce document présente l'infrastructure de surveillance réseau conçue pour le laboratoire DIC-2-SSI. Il s'adresse aux futurs étudiants qui utiliseront ce laboratoire et souhaite leur donner une vision claire et pédagogique de l'architecture mise en place.

L'objectif de cette infrastructure est de capturer, analyser et visualiser le trafic réseau du laboratoire afin de former les étudiants aux techniques professionnelles de surveillance et de forensique réseau. Elle s'inspire du livre blanc du SANS Institute *"Building a Home Network Configured to Collect Artifacts for Supporting Network Forensic Incident Response"*.

---

## 2. Décisions de Conception

Avant toute implémentation, nous avons répondu aux questions fondamentales de conception :

| Question | Décision |
|---|---|
| Quelle quantité capturer ? | Capture complète (PCAP) + résumés de flux (NetFlow) |
| Rotation des fichiers PCAP ? | Nouveau fichier toutes les heures ou dès 100MB |
| Durée de rétention ? | PCAP : 7 jours — NetFlow : 30 jours |
| Quelle interface surveiller ? | eth0 (interface LAN) — exclure lo (loopback) |
| Où stocker les données ? | Répertoire `/data/` avec droits restreints (chmod 755) |
| Comment sécuriser le stockage ? | Permissions Unix strictes, accès root uniquement |

---

## 3. Architecture Globale

L'infrastructure est organisée en trois couches séquentielles :

```
┌─────────────────────────────────────────────────────────────┐
│                        INTERNET                             │
└──────────────────────────┬──────────────────────────────────┘
                           │
                    ┌──────▼──────┐
                    │   Routeur   │
                    │  Mikrotik   │
                    └──────┬──────┘
                           │
              ┌────────────▼────────────┐
              │    MACHINE SENSOR       │
              │     (Kali Linux)        │
              │                         │
              │  ┌─────────────────┐   │
              │  │ COUCHE COLLECTE │   │
              │  │  tcpdump        │   │
              │  │  nfpcapd        │   │
              │  └────────┬────────┘   │
              │           │             │
              │  ┌────────▼────────┐   │
              │  │ COUCHE ANALYSE  │   │
              │  │  ARPWatch       │   │
              │  │  Tshark         │   │
              │  │  nfdump         │   │
              │  │  Snort          │   │
              │  └────────┬────────┘   │
              │           │             │
              │  ┌────────▼────────┐   │
              │  │ VISUALISATION   │   │
              │  │  Elasticsearch  │   │
              │  │  Logstash       │   │
              │  │  Kibana         │   │
              │  └─────────────────┘   │
              └─────────────────────────┘
                           │
              ┌────────────▼────────────┐
              │    POSTES ÉTUDIANTS     │
              │   (Switch LAN)          │
              └─────────────────────────┘
```

---

## 4. Couche 1 — Collecte des Données

### 4.1 Capture de Paquets Complets (PCAP)

**Outil utilisé : tcpdump**

tcpdump est un outil de capture réseau en ligne de commande. Il capture l'intégralité des paquets qui transitent sur une interface réseau et les sauvegarde au format PCAP (Packet Capture), un format standard lisible par tous les outils d'analyse réseau.

**Flux de données :**
```
Interface eth0 ──► tcpdump ──► fichiers .pcap ──► /data/pcap/
```

**Stratégie de rotation des fichiers :**

```
Démarrage tcpdump
      │
      ▼
Capture en cours
      │
      ├── 100MB atteints ? ──► Nouveau fichier
      │
      └── 1 heure écoulée ? ──► Nouveau fichier
```

### 4.2 Capture NetFlow

**Outil utilisé : nfpcapd (suite nfdump)**

NetFlow est un protocole de résumé de flux réseau. Au lieu de capturer chaque paquet individuellement (comme PCAP), NetFlow enregistre des métadonnées sur chaque flux : IP source, IP destination, port, protocole, nombre de paquets, volume en bytes. Les fichiers sont beaucoup plus légers que les PCAP.

**Comparaison PCAP vs NetFlow :**

| Critère | PCAP | NetFlow |
|---|---|---|
| Contenu | Paquets complets | Résumés de flux |
| Taille des fichiers | Très volumineux | Légers |
| Niveau de détail | Maximum | Métadonnées uniquement |
| Confidentialité | Contenu visible | Anonymisé |
| Usage | Forensique détaillée | Analyse de tendances |

**Flux de données :**
```
Interface eth0 ──► nfpcapd ──► fichiers nfcapd.* ──► /data/netflow/
```

### 4.3 Surveillance ARP

**Outil utilisé : ARPWatch**

ARP (Address Resolution Protocol) est le protocole qui fait la correspondance entre adresses IP et adresses MAC sur un réseau local. ARPWatch surveille ces échanges et enregistre les paires IP↔MAC détectées.

**Pourquoi surveiller ARP ?**  
Une attaque par ARP Spoofing consiste à usurper l'adresse MAC d'une machine pour intercepter son trafic. ARPWatch détecte ce type d'attaque en signalant tout changement de correspondance IP↔MAC.

**Paires IP↔MAC détectées dans notre laboratoire :**

| Adresse IP | Adresse MAC | Rôle |
|---|---|---|
| 10.0.2.15 | 08:00:27:1f:b7:23 | Machine Kali (Sensor) |
| 10.0.2.2 | 08:00:27:87:7b:18 | Passerelle / Routeur |
| 10.0.2.1 | 52:55:0a:00:02:01 | Serveur DNS/DHCP |

> **Note sur l'option -u :** ARPWatch nécessite les droits root pour capturer les paquets ARP. L'option `-u` lui permet d'abandonner ces privilèges dès le démarrage et de basculer vers un utilisateur non privilégié, réduisant ainsi les risques en cas de compromission du processus.

> **Choix de l'interface :** ARPWatch doit être configuré sur l'interface LAN (eth0) et non sur l'interface loopback (lo) qui ne voit aucun trafic ARP réel.

### 4.4 Surveillance DNS

**Outil utilisé : Tshark (en remplacement de PassiveDNS)**

PassiveDNS est l'outil prévu pour enregistrer les requêtes DNS du réseau. Cependant, des incompatibilités de compilation avec notre version de GCC ont empêché son installation. Tshark, développé par la même équipe que Wireshark et largement utilisé en entreprise, fournit des analyses DNS équivalentes.

**Flux de données DNS :**
```
Fichiers PCAP ──► Tshark (filtre DNS) ──► fichiers *_dns.csv ──► /data/dns/
```

**Exemple de requêtes DNS capturées :**
```
Timestamp               | IP Source   | Domaine requis
------------------------|-------------|------------------
Feb 13, 2026 13:24:29   | 10.0.2.15   | plugins.nessus.org
Feb 13, 2026 14:02:11   | 10.0.2.15   | http.kali.org
Feb 13, 2026 14:02:11   | 10.0.2.15   | packages.ondrej.org
```

---

## 5. Couche 2 — Analyse des Données

### 5.1 Analyse NetFlow avec nfdump

nfdump lit et analyse les fichiers générés par nfpcapd. Il permet de produire des statistiques sur le trafic réseau : top des IP les plus actives, protocoles les plus utilisés, volumes échangés.

**Résultats de l'analyse NetFlow de notre laboratoire :**

```
Top IP sources par volume de données :
┌────────────────┬──────────┬──────────────────────────┐
│ IP Source      │ Bytes    │ Rôle identifié           │
├────────────────┼──────────┼──────────────────────────┤
│ 104.17.253.239 │ 65.6%    │ Cloudflare CDN           │
│ 104.17.254.239 │ 20.0%    │ Cloudflare CDN           │
│ 95.17.81.188   │ 8.0%     │ Serveur externe          │
│ 10.0.2.15      │ 0.5%     │ Machine locale (Kali)    │
└────────────────┴──────────┴──────────────────────────┘
Total : 372 flux | 10.8 MB | Durée : 34 minutes
```

### 5.2 Détection d'Intrusion avec Snort

**Outil utilisé : Snort 3**

Snort est un système de détection d'intrusion (IDS) basé sur des signatures. Il analyse le trafic réseau et le compare à une base de règles connues pour détecter les attaques.

**Différence entre Snort et Zeek :**

| Critère | Snort | Zeek |
|---|---|---|
| Approche | Détection par signatures | Analyse comportementale |
| Usage | Détecte les attaques connues | Enregistre tout le comportement |
| Règles | Community Rules (oink) | Scripts personnalisables |

> **Note :** Zeek n'a pas pu être installé nativement en raison d'une incompatibilité de dépendance (`libbind`) avec Kali Linux. Tshark a assuré l'analyse comportementale du trafic en remplacement.

**Résultats de l'analyse Snort :**
```
Fichiers analysés    : 8 fichiers PCAP
Paquets scannés      : 34 189
Volume analysé       : 165.47 MB
Alertes détectées    : 0
Conclusion           : AUCUNE MENACE DÉTECTÉE
```

---

## 6. Couche 3 — Visualisation avec la Stack ELK

### 6.1 Architecture ELK

La stack ELK (Elasticsearch, Logstash, Kibana) est la plateforme centrale d'analyse et de visualisation de notre infrastructure.

```
Données brutes
     │
     ▼
┌─────────────┐
│   Logstash  │ ◄── Pipeline de traitement
│  (collecte, │     Input → Filter → Output
│   parse,    │
│   enrichit) │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│Elasticsearch│ ◄── Moteur de stockage et recherche
│  (stockage  │     Base de données NoSQL distribuée
│   indexé)   │
└──────┬──────┘
       │
       ▼
┌─────────────┐
│   Kibana    │ ◄── Interface de visualisation
│(dashboards, │     Graphiques, tableaux, recherche
│ graphiques) │
└─────────────┘
```

### 6.2 Index Elasticsearch créés

| Index | Contenu |
|---|---|
| `network-analysis` | Conversations IP, DNS, HTTP, TLS (Tshark) |
| `network-arp` | Paires IP↔MAC (ARPWatch) |

### 6.3 Dashboards Kibana

Les dashboards suivants ont été créés pour visualiser les données collectées :

**Dashboard principal — Analyse du Trafic Réseau :**
- Nombre total de paquets analysés : **34 189**
- Volume total : **165.47 MB**
- Nombre d'IPs uniques détectées : **16**
- Top conversation réseau : `104.17.253.239 ↔ 10.0.2.15 (100%)`

**Dashboard ARPWatch — Surveillance ARP :**
- 3 paires IP↔MAC cartographiées
- Répartition égale des 3 équipements (33.33% chacun)

**Dashboard Snort — Détection d'Intrusions :**
- 0 alerte détectée
- Statut sécurité : **Clean (100%)**
- Niveau de menace : **Safe**

---

## 7. Diagramme de Flux de Données

```
┌──────────┐     paquets      ┌──────────┐    .pcap     ┌──────────┐
│ Réseau   │ ───────────────► │ tcpdump  │ ───────────► │/data/pcap│
│  eth0    │                  └──────────┘              └────┬─────┘
│          │     flux         ┌──────────┐   nfcapd.*        │
│          │ ───────────────► │ nfpcapd  │ ──────────► /data/netflow
│          │                  └──────────┘                   │
│          │     ARP          ┌──────────┐   arp.dat         │
│          │ ───────────────► │ ARPWatch │ ──────────► /data/arp
└──────────┘                  └──────────┘                   │
                                                             │
                              ┌──────────┐                   │
                    .pcap ──► │  Tshark  │ ──► *_dns.csv     │
                              │  Snort   │ ──► alertes        │
                              └──────────┘                   │
                                                             ▼
                              ┌──────────────────────────────────┐
                              │           Logstash               │
                              │    (parse + enrichit + envoie)   │
                              └──────────────────┬───────────────┘
                                                 │
                                                 ▼
                              ┌──────────────────────────────────┐
                              │         Elasticsearch            │
                              │  network-analysis | network-arp  │
                              └──────────────────┬───────────────┘
                                                 │
                                                 ▼
                              ┌──────────────────────────────────┐
                              │             Kibana               │
                              │    Dashboards | Visualisations   │
                              └──────────────────────────────────┘
```

---

## 8. Organisation du Stockage

```
/data/
├── pcap/          ← Fichiers de capture complète (.pcap)
├── netflow/       ← Fichiers de flux réseau (nfcapd.*)
├── dns/           ← Logs des requêtes DNS
├── arp/           ← Paires IP↔MAC (arp.dat, arp_summary.txt)
├── logs/          ← Logs des services (pare-feu, DHCP)
└── analysis/      ← Résultats d'analyse (rapports Tshark, Snort)
```

---

## 9. Avertissement Legal

> ⚠️ **AVERTISSEMENT — Laboratoire de Cybersécurité DIC-2-SSI**
>
> **Tous les accès Internet sont surveillés et enregistrés.**
>
> Vous ne devez avoir aucune attente en matière de confidentialité dans votre utilisation de ce réseau. L'utilisation de ce réseau constitue un consentement à la surveillance, la récupération et la divulgation de toute information stockée sur le réseau, à quelque fin que ce soit.

---

## 10. Conclusion

L'infrastructure de surveillance réseau du laboratoire DIC-2-SSI offre une couverture complète du trafic réseau à travers trois couches complémentaires. Les étudiants qui utiliseront ce laboratoire disposeront d'un environnement professionnel leur permettant de pratiquer la capture de paquets, l'analyse de flux, la détection d'intrusions et la visualisation de données réseau — compétences fondamentales dans le domaine de la cybersécurité.

---

*Document public — DIC-2-SSI 2025-2026 | Ndeye Aita SECK & Salimata Sene DIOP*
