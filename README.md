# Sonde Réseau (version Python)

> **Page commune des deux versions :** [Sonde Réseau](https://github.com/choisnel56-ui/SondeReseauWin) présente l'application Windows et cette version Python côte à côte, avec leurs liens de téléchargement.

Analyseur de trafic réseau local, dans le même esprit que Wireshark, avec une interface web. Il capture les paquets de la carte réseau, les décode et les affiche en direct dans le navigateur.

![Liste des paquets et détail d'un paquet](docs/screenshots/paquets.png)

![Vue d'ensemble](docs/screenshots/vue-ensemble.png)

Une version Windows native, sans Python, existe aussi : [SondeReseauWin](https://github.com/choisnel56-ui/SondeReseauWin).

## Fonctions

- Capture en direct sur l'interface réseau de votre choix, avec un filtre de capture BPF facultatif.
- Liste des paquets, avec le détail de chaque paquet : couches, champs et octets.
- **Filtre d'affichage** avec vérification en direct, par exemple :
  ```
  dns
  tcp and port==443
  ip==1.1.1.1
  !arp
  tls or quic
  google
  ```
- Statistiques : protocoles, hôtes, et programmes du PC à l'origine du trafic.
- Résolution des noms d'hôtes.
- **Enregistrement au format .pcap**, lisible par Wireshark, et **ouverture** de fichiers .pcap ou .pcapng.

L'interface web n'écoute que sur la machine locale : http://127.0.0.1:8765

## Prérequis

- Windows, avec [Python 3](https://www.python.org/downloads/) : cochez « Add python.exe to PATH » pendant l'installation.
- [Npcap](https://npcap.com/#download), gratuit, pour la capture des paquets.
- Les bibliothèques Python `scapy` et `psutil`. Le lanceur les installe automatiquement si elles manquent.
- Droits administrateur recommandés, pour voir les programmes derrière toutes les connexions.

## Utilisation

Double-cliquez sur **`Lancer Sonde.bat`**, ou bien lancez :

```powershell
python -m pip install --user scapy psutil
python sonde.py
```

Le navigateur s'ouvre sur l'interface. Choisissez une interface, puis cliquez sur **Démarrer**.

## Fichiers

| Fichier | Rôle |
|---|---|
| `sonde.py` | Capture (scapy + Npcap), serveur web local et API |
| `decode.py` | Décodage rapide des trames (sans scapy) pour la liste et les statistiques |
| `web/index.html` | Interface web |
| `Lancer Sonde.bat` | Lanceur : installe les dépendances si besoin, puis démarre la sonde |

## Technologies

- Python 3, [scapy](https://scapy.net/), [psutil](https://github.com/giampaolo/psutil)
- Npcap
- HTML / CSS / JavaScript, sans framework

## Licence

Distribué sous licence [MIT](LICENSE) : vous pouvez utiliser, copier, modifier et redistribuer ce code librement, à condition de conserver la mention de copyright et le texte de la licence. Le logiciel est fourni « tel quel », sans garantie.
