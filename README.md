# BanqueZT — Projet Zero Trust SQL Server (Édition Linux)

Ce dépôt contient l'ensemble des scripts T-SQL et outils de préparation pour mettre en œuvre une architecture **Zero Trust** sur une base de données bancaire fictive (`BanqueZT`) sous **Microsoft SQL Server 2022 sur Linux** (Debian / Ubuntu).

L'objectif pédagogique est de partir d'une base **volontairement vulnérable**, de prouver ses failles par un audit initial, puis d'appliquer progressivement toutes les couches de défense (contrôle d'accès, chiffrement, sauvegarde/restauration, audit et durcissement) jusqu'à la validation finale (`T01` à `T20`).

> **Note sur les mots de passe** : les mots de passe présents dans les scripts (`123`, `Gu!ch3t#2026Zt`, `Adm!Pr0jet#2026Zt`, etc.) sont uniquement destinés à un environnement de TP/test isolé. **Ne jamais déployer ces scripts tels quels en production.**

---

## 1. Architecture du projet

```text
ZeroTrust_linux/
├── README.md                                              # Ce guide
├── setup-linux.sh                                         # Script de préparation Linux (dossiers + droits + vérifs)
├── .gitignore                                             # Exclut sauvegardes, certificats, audits et fichiers temporaires
├── commun/
│   └── tests/
│       └── tests.sql                                      # Batterie de tests finaux T01 à T20
└── individuel/
    ├── base-vulnerable/scripts/
    │   ├── base-vulnerable.sql                            # Crée BanqueZT avec des failles volontaires
    │   └── reset.sql                                      # Remet l'environnement à zéro
    ├── audit-initial/scripts/
    │   └── audit-initial.sql                              # Met en évidence les failles avant correction
    ├── acces/scripts/
    │   ├── identites-roles.sql                            # Mots de passe forts + rôles RBAC + hiérarchie
    │   ├── schemas-vues-procedures.sql                    # Micro-segmentation (schémas, vues, procédures)
    │   └── injection-sql.sql                              # Correction des procédures vulnérables (requêtes paramétrées)
    ├── chiffrement/scripts/
    │   └── chiffrement.sql                                # TDE, chiffrement de colonne, suppression CVV, hachage, masquage
    ├── sauvegarde-restauration/scripts/
    │   ├── sauvegarde.sql                                 # Chaîne de sauvegarde FULL / DIFF / LOG
    │   └── restauration.sql                               # Simulation de sinistre (DROP TABLE) + reprise PITR (STOPAT)
    └── audit-durcissement/scripts/
        ├── audit.sql                                      # SQL Server Audit (serveur + base)
        ├── durcissement.sql                               # Désactivation de sa, réduction surface d'attaque
        └── logon-trigger.sql                              # Contrôle horaire des connexions (07h00–19h59)
```

---

## 2. Prérequis

- **OS** : Linux (testé sur Debian GNU/Linux 13 `trixie`, `x86_64`).
- **Moteur** : Microsoft SQL Server 2022 (`mssql-server`) installé nativement via `systemd` (`mssql-server.service`), écoutant sur le port `1433`.
- **Client SQL** (au choix) :
  - **VS Code** avec l'extension **SQL Server (mssql)** *(recommandé en interface graphique)* ;
  - ou **`sqlcmd`** (`mssql-tools18`) en ligne de commande.

---

## 3. Préparation de l'environnement Linux (`setup-linux.sh`)

Sous Linux, SQL Server s'exécute avec le compte système dédié **`mssql`** (et non avec votre utilisateur personnel). Il a donc besoin de dossiers appartenant à `mssql:mssql` pour écrire les sauvegardes (`.bak`, `.trn`), les certificats (`.cer`, `.pvk`) et les journaux d'audit (`.sqlaudit`).

Avant de lancer le premier script SQL, exécutez :

```bash
cd ZeroTrust_linux
sudo ./setup-linux.sh
```

Ce script :
1. Vérifie que `mssql-server.service` est actif (et tente de le démarrer sinon).
2. Vérifie l'existence du compte système `mssql`.
3. Crée `/var/opt/mssql/BanqueZT/Backup` et `/var/opt/mssql/BanqueZT/Audit` avec `chown -R mssql:mssql` et `chmod 750`.
4. Détecte votre édition de SQL Server (et vous avertit si vous êtes en édition **Express**, où le chiffrement **TDE** n'est pas disponible).

*(Optionnel : passez `sudo SQLCMDPASSWORD='<mot_de_passe_sa>' ./setup-linux.sh` si `sqlcmd` est installé pour interroger directement l'édition.)*

---

## 4. Configuration de la connexion dans VS Code (extension MSSQL)

Pour éviter les erreurs SSL et les blocages lors des restaurations, créez vos profils de connexion ainsi :

| Paramètre | Valeur recommandée |
| :--- | :--- |
| **Server name** | `127.0.0.1` (ou `localhost`) |
| **Port** | `1433` |
| **Trust server certificate** | ✅ **Coché** *(indispensable avec le certificat auto-signé local)* |
| **Authentication type** | `SQL Login` |
| **Encrypt** | `Mandatory` |
| **Database name** | **Laisser vide (`master`)** pour `sa` et `adm_projet` ; `BanqueZT` pour `u_guich1` |

> **Important** : laisser `Database name` vide (`master`) pour les comptes admin évite qu'une session ouverte sur `BanqueZT` ne gêne `DROP DATABASE` (`reset.sql`) ou `SET SINGLE_USER` (`restauration.sql`).

---

## 5. Ordre d'exécution complet des scripts

⚠️ **Changement de compte admin en cours de route** :
- **Étapes 1 à 10** : connectez-vous avec **`sa`**. *(Attention : `base-vulnerable.sql` réinitialise le mot de passe de `sa` à `123` pour le TP, et `durcissement.sql` crée `adm_projet` puis **désactive `sa`**.)*
- **Étapes 11 à 12 (et `reset.sql`)** : connectez-vous avec **`adm_projet`** (mot de passe : `Adm!Pr0jet#2026Zt`).

| Étape | Script | Compte à utiliser | Description |
| :---: | :--- | :--- | :--- |
| **0** | `setup-linux.sh` | `sudo` (terminal) | Prépare `/var/opt/mssql/BanqueZT/{Backup,Audit}` et les droits `mssql:mssql` |
| **1** | `individuel/base-vulnerable/scripts/base-vulnerable.sql` | `sa` | Crée la base `BanqueZT`, les données fictives et les failles initiales (`sa` → `123`) |
| **2** | `individuel/audit-initial/scripts/audit-initial.sql` | `sa` | Met en évidence les failles avant sécurisation (pour captures d'audit) |
| **3** | `individuel/acces/scripts/identites-roles.sql` | `sa` | Applique des mots de passe forts, retire `db_owner`, crée les rôles RBAC |
| **4** | `individuel/acces/scripts/schemas-vues-procedures.sql` | `sa` | Crée les schémas `guichet`, `credit`, `compta`, bloque `guest` et `dbo` |
| **5** | `individuel/acces/scripts/injection-sql.sql` | `sa` | Remplace les procédures vulnérables par des requêtes paramétrées |
| **6** | `individuel/chiffrement/scripts/chiffrement.sql` | `sa` | Active le TDE, chiffre les numéros de carte, supprime le CVV, hache et masque |
| **7** | `individuel/sauvegarde-restauration/scripts/sauvegarde.sql` | `sa` | Passe en mode `FULL` et exécute une chaîne `FULL` + `DIFF` + `LOG` |
| **8** | `individuel/sauvegarde-restauration/scripts/restauration.sql` | `sa` *(1 seul onglet)* | Simule un `DROP TABLE` et restaure sans perte via `STOPAT` |
| **9** | `individuel/audit-durcissement/scripts/audit.sql` | `sa` | Active `Audit_Banque`, `Spec_Serveur` et `Spec_BD` |
| **10** | `individuel/audit-durcissement/scripts/durcissement.sql` | `sa` | Crée `adm_projet`, **désactive `sa`**, retire `app_banque` de `sysadmin` |
| **11** | `individuel/audit-durcissement/scripts/logon-trigger.sql` | `adm_projet` | Restreint les connexions `u_*` à la plage `07h00–19h59` |
| **12** | `commun/tests/tests.sql` | `adm_projet` *(1 seul onglet)* | Exécute la validation complète `T01` à `T19` (+ instructions `T11`/`T20`) |
| **Reset** | `individuel/base-vulnerable/scripts/reset.sql` | `adm_projet` (ou `sa`) | Nettoie la base, les audits, le trigger et les logins du projet |

### Règles importantes d'exécution
- **Un seul onglet / une seule session** pour `restauration.sql` et `tests.sql` : ils utilisent des objets temporaires (`#incident`, `#chrono`, `#tester`) qui doivent survivre entre les `GO`. Exécutez tout le fichier d'un seul coup.
- **Édition Express** : `TDE` (partie A de `chiffrement.sql`) n'est pas supporté sur SQL Server Express. Exécutez uniquement les parties B à E si vous utilisez Express.
- **Trigger de connexion (`logon-trigger.sql`)** : gardez toujours une session `adm_projet` ouverte avant de l'activer. En cas de blocage hors plage horaire lors de vos tests, désactivez-le temporairement avec :
  ```sql
  DISABLE TRIGGER trg_logon_contexte ON ALL SERVER;
  ```

---

## 6. Tester les connexions réelles (T11 et T20)

`EXECUTE AS USER` dans `tests.sql` vérifie les droits dans la base, mais pas l'authentification réelle. Pour valider **T11** et **T20** :

1. **T11 (échec de connexion audité)** :
   - Créez ou utilisez une connexion `u_guich1` avec un **mauvais mot de passe** (la connexion échoue).
   - Dans l'onglet `adm_projet`, relancez la requête `T11` de `tests.sql` (`action_id = 'LGIF'`) pour vérifier que l'échec est bien journalisé.
2. **T20 (connexion réelle `u_guich1`)** :
   - Connectez-vous avec **`u_guich1`**, mot de passe **`Gu!ch3t#2026Zt`**, base **`BanqueZT`** (entre `07h00` et `19h59` heure serveur).
   - Exécutez :
     ```sql
     SELECT USER_NAME();         -- Doit retourner : u_guich1
     SELECT * FROM dbo.Client;   -- Doit être refusé (erreur 229)
     ```

---

## 7. Exécution alternative en ligne de commande (`sqlcmd`)

Si vous installez `mssql-tools18` sous Debian :

```bash
export PATH="$PATH:/opt/mssql-tools18/bin"

# Exemple avant durcissement.sql (avec sa)
sqlcmd -S localhost -U sa -P '123' -C -i individuel/acces/scripts/identites-roles.sql

# Exemple après durcissement.sql (avec adm_projet)
sqlcmd -S localhost -U adm_projet -P 'Adm!Pr0jet#2026Zt' -C -i commun/tests/tests.sql
```

*(Le drapeau `-C` accepte le certificat auto-signé de l'instance locale.)*

---

## 8. Fin de TP : rétablir `sa` (si vous avez d'autres bases locales)

Si vous utilisez `sa` pour d'autres projets sur le même serveur, réactivez-le et remettez votre mot de passe personnel depuis votre connexion `adm_projet` avant de nettoyer :

```sql
ALTER LOGIN sa ENABLE;
ALTER LOGIN sa WITH PASSWORD = '<votre_vrai_mot_de_passe>';
```

---

## 9. Différences principales par rapport à la version Windows

- **Chemins** : `C:\BanqueZT\...` remplacé par `/var/opt/mssql/BanqueZT/Backup` et `/var/opt/mssql/BanqueZT/Audit`.
- **Création de dossiers** : `xp_create_subdir` crée `/var/opt/mssql/BanqueZT` avant `Backup` / `Audit` (complété par `setup-linux.sh`).
- **TLS** : configuré via `/opt/mssql/bin/mssql-conf` (`network.tlscert`, `network.tlskey`, `network.forceencryption = 1`) + `systemctl restart mssql-server`.
- **Pare-feu & automatisation** : `ufw` / `nftables` sur le port `1433`, et SQL Server Agent (`mssql-conf set sqlagent.enabled true`) ou `cron` / `systemd timer` à la place du Planificateur de tâches Windows.
- **`xp_cmdshell` et `Ole Automation Procedures`** : configurables via `sp_configure` pour les tests d'audit (`T16`), mais non supportés à l'exécution sous Linux.
