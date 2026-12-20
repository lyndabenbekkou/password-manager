# password-manager

Gestionnaire de mots de passe local en ligne de commande, écrit en C. Les entrées sont chiffrées en AES-256-CBC avec une clé dérivée du mot de passe maître (PBKDF2), puis stockées dans une base SQLite.

## Objectif

Mettre en pratique le développement sécurisé en C : usage correct d'OpenSSL, dérivation de clé, gestion des IV, effacement des secrets en mémoire et validation des entrées.

## Fonctionnalités

- Comptes utilisateurs protégés par un mot de passe maître (8 caractères minimum, majuscule, minuscule, chiffre et caractère spécial obligatoires).
- Clé de chiffrement dérivée avec PBKDF2-HMAC-SHA256, 100 000 itérations, sel aléatoire par utilisateur. La clé n'est jamais écrite sur disque.
- Mot de passe, nom du service et identifiant chiffrés en AES-256-CBC, avec un IV aléatoire pour chaque valeur.
- Changement du mot de passe maître avec rechiffrement de toutes les entrées.
- Saisie du mot de passe sans écho, effacement des buffers sensibles (`volatile`) après usage.
- Session expirée après 30 minutes.
- Tests unitaires et tests d'intégration.

## Technologies

C11, OpenSSL (libcrypto), SQLite3, Make.

## Installation et utilisation

Dépendances sous Debian / Ubuntu :

```bash
sudo apt install build-essential libssl-dev libsqlite3-dev
```

```bash
git clone https://github.com/lyndabenbekkou/password-manager.git
cd password-manager/src
make          # compile ./password_manager
make run      # compile et lance
make test     # tests unitaires et d'intégration
make clean
```

La base est créée dans `src/password_manager.db`.

## Structure

```
src/main.c            menus et saisie utilisateur
src/auth.c, auth.h    inscription, connexion, session, changement du mot de passe maître
src/crypto.c, .h      AES-256-CBC, PBKDF2, sel, hachage
src/database.c, .h    requêtes SQLite préparées
src/config.h          paramètres de sécurité et messages
src/common.h          structures et codes d'erreur
src/test/             tests unitaires et d'intégration
src/Makefile
```

## Limites et suites possibles

- Le mot de passe maître est vérifié avec un SHA-256 salé : passer à PBKDF2 ou Argon2 pour ralentir une attaque hors ligne sur la base.
- AES-CBC sans MAC : passer à AES-GCM pour détecter une modification des données chiffrées.
- Pas de limitation du nombre de tentatives de connexion.
