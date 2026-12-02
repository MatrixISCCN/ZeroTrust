/* ============================================================
   chiffrement.sql (P3, etape 5b)
   A) TDE            : chiffrement au repos de toute la base
   B) Colonne        : numero de carte (cle symetrique)
   C) Suppression    : CVV (ne doit jamais etre stocke)
   D) Hachage        : mots de passe applicatifs
   E) Masquage       : CIN, telephone, e-mail
   Prerequis : dossier /var/opt/mssql/BanqueZT/Backup (droit
   d'ecriture pour le compte de service mssql), scripts de P2 deja
   executes. Creer les dossiers avec setup-linux.sh (racine).
   Attention : TDE n'existe pas dans l'edition Express.
   ============================================================ */
USE master;
GO
SELECT SERVERPROPERTY('Edition') AS edition;   -- Express => TDE indisponible : sauter la partie A
GO
-- Linux : creer le parent puis le sous-dossier (xp_create_subdir ne cree pas toute l'arborescence)
EXEC master.sys.xp_create_subdir N'/var/opt/mssql/BanqueZT';
EXEC master.sys.xp_create_subdir N'/var/opt/mssql/BanqueZT/Backup';
GO

/* ---------- A) TDE : cle principale -> certificat -> cle de chiffrement de la base ---------- */
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = '##MS_DatabaseMasterKey##')
  CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'M@ster#Key2026!Zt';
GO
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'Cert_TDE')
  CREATE CERTIFICATE Cert_TDE WITH SUBJECT = 'TDE BanqueZT';
GO
-- INDISPENSABLE : sauvegarder le certificat ET sa cle privee (sans eux, restauration impossible).
-- Ces fichiers ne vont JAMAIS dans Git. Ils ne sont crees que s'ils n'existent pas deja.
DECLARE @f TABLE (file_exists INT, is_dir INT, parent_exists INT);
INSERT @f EXEC master.dbo.xp_fileexist N'/var/opt/mssql/BanqueZT/Backup/Cert_TDE.cer';
IF NOT EXISTS (SELECT 1 FROM @f WHERE file_exists = 1)
  BACKUP CERTIFICATE Cert_TDE
    TO FILE = '/var/opt/mssql/BanqueZT/Backup/Cert_TDE.cer'
    WITH PRIVATE KEY (FILE = '/var/opt/mssql/BanqueZT/Backup/Cert_TDE.pvk',
                      ENCRYPTION BY PASSWORD = 'Pvk#2026!Str0ng');
GO

USE BanqueZT;
GO
CREATE DATABASE ENCRYPTION KEY
  WITH ALGORITHM = AES_256
  ENCRYPTION BY SERVER CERTIFICATE Cert_TDE;
GO
ALTER DATABASE BanqueZT SET ENCRYPTION ON;
GO
WAITFOR DELAY '00:00:05';
-- Verification : encryption_state = 3 (chiffree)
SELECT DB_NAME(database_id) AS bd, encryption_state, percent_complete, key_algorithm, key_length
FROM sys.dm_database_encryption_keys
WHERE database_id = DB_ID('BanqueZT');
GO

/* ---------- B) Chiffrement de colonne : numero de carte ---------- */
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = '##MS_DatabaseMasterKey##')
  CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'Db!M@ster#2026Zt';
GO
CREATE CERTIFICATE Cert_Colonnes WITH SUBJECT = 'Chiffrement des colonnes sensibles';
GO
CREATE SYMMETRIC KEY Cle_Donnees
  WITH ALGORITHM = AES_256
  ENCRYPTION BY CERTIFICATE Cert_Colonnes;
GO
-- Sauvegarde du certificat de colonnes (sans lui, les donnees chiffrees sont perdues)
DECLARE @f2 TABLE (file_exists INT, is_dir INT, parent_exists INT);
INSERT @f2 EXEC master.dbo.xp_fileexist N'/var/opt/mssql/BanqueZT/Backup/Cert_Colonnes.cer';
IF NOT EXISTS (SELECT 1 FROM @f2 WHERE file_exists = 1)
  BACKUP CERTIFICATE Cert_Colonnes
    TO FILE = '/var/opt/mssql/BanqueZT/Backup/Cert_Colonnes.cer'
    WITH PRIVATE KEY (FILE = '/var/opt/mssql/BanqueZT/Backup/Cert_Colonnes.pvk',
                      ENCRYPTION BY PASSWORD = 'PvkCol#2026!Str0ng');
GO
ALTER TABLE dbo.Carte ADD num_carte_chiffre VARBINARY(256) NULL;
GO
OPEN SYMMETRIC KEY Cle_Donnees DECRYPTION BY CERTIFICATE Cert_Colonnes;
UPDATE dbo.Carte
SET num_carte_chiffre = ENCRYPTBYKEY(KEY_GUID('Cle_Donnees'), num_carte);
CLOSE SYMMETRIC KEY Cle_Donnees;
GO

/* ---------- C) Plus de clair : numero de carte, et CVV (interdit par PCI-DSS) ---------- */
ALTER TABLE dbo.Carte DROP COLUMN num_carte;
ALTER TABLE dbo.Carte DROP COLUMN cvv;
GO
-- Dechiffrement reserve au role r_dba_secu
GRANT VIEW DEFINITION ON SYMMETRIC KEY::Cle_Donnees TO r_dba_secu;
GRANT CONTROL ON CERTIFICATE::Cert_Colonnes         TO r_dba_secu;
GO
-- Test de dechiffrement (compte administrateur)
OPEN SYMMETRIC KEY Cle_Donnees DECRYPTION BY CERTIFICATE Cert_Colonnes;
SELECT TOP 5 id_carte, num_carte_chiffre,
       CONVERT(VARCHAR(19), DECRYPTBYKEY(num_carte_chiffre)) AS num_carte_dechiffre
FROM dbo.Carte;
CLOSE SYMMETRIC KEY Cle_Donnees;
GO

/* ---------- D) Mots de passe applicatifs : hachage (plus de clair) ---------- */
ALTER TABLE dbo.Utilisateur_App ADD mdp_hash VARBINARY(32) NULL;
GO
-- Sel simplifie (id_user) : suffisant pour le TP. En production : bcrypt/Argon2 cote application.
UPDATE dbo.Utilisateur_App
SET mdp_hash = HASHBYTES('SHA2_256', CONCAT(mot_de_passe, CAST(id_user AS VARCHAR(10))));
GO
ALTER TABLE dbo.Utilisateur_App DROP COLUMN mot_de_passe;
GO

/* ---------- E) Masquage dynamique des donnees personnelles ---------- */
ALTER TABLE dbo.Client ALTER COLUMN cin       ADD MASKED WITH (FUNCTION = 'partial(2,"XXXXXX",0)');
ALTER TABLE dbo.Client ALTER COLUMN telephone ADD MASKED WITH (FUNCTION = 'partial(2,"XXXXXX",2)');
ALTER TABLE dbo.Client ALTER COLUMN email     ADD MASKED WITH (FUNCTION = 'email()');
GO
-- Le masquage n'est pas du chiffrement : il cache aux comptes sans droit UNMASK, il ne protege pas un fichier vole.
SELECT OBJECT_NAME(object_id) AS tbl, name AS colonne, masking_function
FROM sys.masked_columns;
GO

/* ---------- En transit : TLS (a faire hors T-SQL, sous Linux) ----------
   1) Deposer le certificat et sa cle prives dans un dossier lisible par mssql
      (par exemple /var/opt/mssql/secrets/mssql.pem et /var/opt/mssql/secrets/mssql.key).
   2) Configurer l'instance avec mssql-conf
      (network.tlscert = ..., network.tlskey = ..., network.forceencryption = 1) :
        sudo /opt/mssql/bin/mssql-conf set network.tlscert /var/opt/mssql/secrets/mssql.pem
        sudo /opt/mssql/bin/mssql-conf set network.tlskey  /var/opt/mssql/secrets/mssql.key
        sudo /opt/mssql/bin/mssql-conf set network.forceencryption 1
   3) Redemarrer le service :
        sudo systemctl restart mssql-server
   Verification : */
SELECT session_id, encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID;
GO
