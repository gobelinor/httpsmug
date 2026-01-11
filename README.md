# Smuggler2020 🔍

Outil de détection automatisée des vulnérabilités HTTP Request Smuggling.

## Description

Smuggler2020 est un scanner de sécurité qui détecte plusieurs types de vulnérabilités HTTP Request Smuggling :
- **CL.TE** : Content-Length vs Transfer-Encoding
- **TE.CL** : Transfer-Encoding vs Content-Length  
- **CL0** : Content-Length zéro
- **0CL** : Zéro Content-Length

L'outil teste également si la méthode TRACE est activée sur le serveur cible.

## Installation
```bash
pip install requests tqdm
```

## Usage

### Scan d'un seul hôte
```bash
# Tester toutes les vulnérabilités
python smuggler2020.py -u example.com --all

# Tester une vulnérabilité spécifique
python smuggler2020.py -u example.com --clte
python smuggler2020.py -u example.com --tecl
python smuggler2020.py -u example.com --CL0
python smuggler2020.py -u example.com --_0CL

# Avec un endpoint spécifique
python smuggler2020.py -u example.com/api/endpoint --all
```

### Scan de plusieurs hôtes
```bash
# À partir d'un fichier texte (un hôte par ligne)
python smuggler2020.py -l hosts.txt --all
```

### Options avancées
```bash
# Changer le User-Agent
python smuggler2020.py -u example.com --all -A "Custom-Agent/1.0"

# Changer la méthode HTTP (défaut: POST)
python smuggler2020.py -u example.com --all -method GET

# Mode verbose (affiche tous les tests)
python smuggler2020.py -u example.com --all -verbose
```

## Fonctionnalités

- ✅ Détection automatique de 4 types de vulnérabilités Request Smuggling
- ✅ Test de multiples variations de headers HTTP
- ✅ Vérification de la méthode TRACE
- ✅ Sanity checks automatiques
- ✅ Logs détaillés dans `logs/smuggler2020_YYYY-MM-DD.log`
- ✅ Scan en masse avec barre de progression
- ✅ Timeout automatique (5 min par hôte en mode liste)
- ✅ Génération de payloads prêts pour Burp Suite

## Format du fichier de liste
```
example.com
test.com/api
vulnerable-site.net
```

## Logs

Les résultats sont automatiquement sauvegardés dans `logs/smuggler2020_YYYY-MM-DD.log`.

En mode normal, seules les vulnérabilités détectées sont affichées et loguées.
En mode verbose (`-verbose`), tous les tests sont enregistrés.

## Avertissement

⚠️ Cet outil est destiné à des tests de sécurité autorisés uniquement. L'utilisation sur des systèmes sans permission est illégale.

