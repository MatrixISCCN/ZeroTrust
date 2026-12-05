/* ============================================================
   BanqueZT - 20 : Protection des donnees
     Partie A : TDE (chiffrement de toute la base au repos)
     Partie B : chiffrement de colonne (numero de carte) + suppression du CVV
     Partie C : hachage des mots de passe de l'application
     Partie D : masquage dynamique (CIN, telephone, email, salaire)
     Partie E : tests (preuves pour le rapport)
   Projet Zero Trust - Securite des bases de donnees
   Auteur : P3   Etape : 5
   Pre-requis : 00, puis les scripts de P2 (identites-roles, schemas-vues-procedures)
                executes ; dossier C:\SQLKeys cree (coffre des certificats,
                SEPARE du dossier des sauvegardes)
   Rejouable : OUI. Chaque etape verifie d'abord si elle a deja ete faite
               (IF NOT EXISTS / COL_LENGTH) et ne refait que ce qui manque.
               On peut aussi executer une partie plusieurs fois.
   Failles corrigees : F14 (base non chiffree), F6, F7, F8
   ============================================================ */

/* ============================================================
   PARTIE A - TDE (Transparent Data Encryption)
   Chaine de cles : Service Master Key -> Master Key (master)
                    -> Certificat -> Database Encryption Key (BanqueZT)
   ============================================================ */
USE master;
GO
-- A1. Cle maitre de la base master (creee une seule fois sur le serveur)
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = '##MS_DatabaseMasterKey##')
  CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'Master#Key_BanqueZT_2026!';
ELSE
  PRINT 'A1 : cle maitre de master deja presente';
GO
-- A2. Certificat serveur qui protegera la cle de chiffrement de BanqueZT
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'Cert_TDE_BanqueZT')
  CREATE CERTIFICATE Cert_TDE_BanqueZT WITH SUBJECT = 'Certificat TDE - BanqueZT';
ELSE
  PRINT 'A2 : certificat TDE deja present';
GO
-- A3. Sauvegarde du certificat : SANS lui, impossible de restaurer la base ailleurs
--     Zero Trust : la cle n'est JAMAIS rangee a cote des donnees qu'elle protege.
--     -> dossier C:\SQLKeys, distinct de C:\SQLBackups (en production : coffre
--        hors ligne, HSM ou Key Vault). Jamais de .cer / .pvk sur GitHub.
--     Si les fichiers existent deja, SQL Server refuse de les ecraser : on l'affiche.
BEGIN TRY
  BACKUP CERTIFICATE Cert_TDE_BanqueZT
    TO FILE = 'C:\SQLKeys\Cert_TDE_BanqueZT.cer'
    WITH PRIVATE KEY (
      FILE = 'C:\SQLKeys\Cert_TDE_BanqueZT.pvk',
      ENCRYPTION BY PASSWORD = 'Cert#Backup_BanqueZT_2026!'
    );
  PRINT 'A3 : certificat TDE sauvegarde dans C:\SQLKeys';
END TRY
BEGIN CATCH
  PRINT 'A3 : sauvegarde du certificat non refaite -> ' + ERROR_MESSAGE();
  PRINT '     (normal si les fichiers .cer/.pvk existent deja ; "error 5" = acces refuse au dossier)';
END CATCH
GO

USE BanqueZT;
GO
-- A4. Cle de chiffrement de la base (DEK), protegee par le certificat
IF NOT EXISTS (SELECT 1 FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID('BanqueZT'))
  CREATE DATABASE ENCRYPTION KEY
    WITH ALGORITHM = AES_256
    ENCRYPTION BY SERVER CERTIFICATE Cert_TDE_BanqueZT;
ELSE
  PRINT 'A4 : cle de chiffrement de la base deja presente';
GO
-- A5. Activation du chiffrement (seulement si pas deja active)
IF (SELECT is_encrypted FROM sys.databases WHERE name = 'BanqueZT') = 0
  ALTER DATABASE BanqueZT SET ENCRYPTION ON;
ELSE
  PRINT 'A5 : chiffrement TDE deja active';
GO
-- A6. Verification : encryption_state = 3 -> base chiffree (2 = chiffrement en cours)
SELECT DB_NAME(database_id) AS bd, encryption_state, key_algorithm, key_length
FROM sys.dm_database_encryption_keys
WHERE database_id = DB_ID('BanqueZT');
GO

/* ============================================================
   PARTIE B - Chiffrement de colonne : numero de carte (F7)
   Chaine : Master Key (BanqueZT) -> Certificat -> Cle symetrique AES
   Remarque : les instructions qui citent num_carte / cvv sont dans EXEC(...)
   car, une fois ces colonnes supprimees, SQL Server refuserait de lire
   le lot entier (erreur "nom de colonne non valide").
   ============================================================ */
USE BanqueZT;
GO
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = '##MS_DatabaseMasterKey##')
  CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'DbMaster#Key_BanqueZT_2026!';
GO
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'Cert_Colonnes')
  CREATE CERTIFICATE Cert_Colonnes WITH SUBJECT = 'Chiffrement des colonnes sensibles';
GO
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE name = 'Cle_Colonnes')
  CREATE SYMMETRIC KEY Cle_Colonnes
    WITH ALGORITHM = AES_256
    ENCRYPTION BY CERTIFICATE Cert_Colonnes;
GO
-- B1. Nouvelles colonnes : version chiffree + version masquee (4 derniers chiffres)
IF COL_LENGTH('dbo.Carte', 'num_carte_chiffre') IS NULL
  ALTER TABLE dbo.Carte ADD num_carte_chiffre VARBINARY(256) NULL;
IF COL_LENGTH('dbo.Carte', 'num_carte_masque') IS NULL
  ALTER TABLE dbo.Carte ADD num_carte_masque VARCHAR(19) NULL;
GO
-- B2. Remplissage (seulement si le numero en clair existe encore)
IF COL_LENGTH('dbo.Carte', 'num_carte') IS NOT NULL
  EXEC (N'
    OPEN SYMMETRIC KEY Cle_Colonnes DECRYPTION BY CERTIFICATE Cert_Colonnes;
    UPDATE dbo.Carte
    SET num_carte_chiffre = ENCRYPTBYKEY(KEY_GUID(''Cle_Colonnes''), num_carte),
        num_carte_masque  = ''**** **** **** '' + RIGHT(num_carte, 4);
    CLOSE SYMMETRIC KEY Cle_Colonnes;');
ELSE
  PRINT 'B2 : numeros de carte deja chiffres';
GO
-- B3. Suppression des donnees en clair
--     Le CVV est supprime, pas chiffre : la norme PCI-DSS interdit de le stocker.
IF COL_LENGTH('dbo.Carte', 'num_carte') IS NOT NULL
  EXEC (N'ALTER TABLE dbo.Carte DROP COLUMN num_carte;');
IF COL_LENGTH('dbo.Carte', 'cvv') IS NOT NULL
  EXEC (N'ALTER TABLE dbo.Carte DROP COLUMN cvv;');
GO

/* ============================================================
   PARTIE C - Hachage des mots de passe de l'application (F8)
   Un hash ne se dechiffre pas : on compare des hash.
   Le "sel" aleatoire empeche deux mots de passe identiques
   d'avoir le meme hash (protection contre les tables arc-en-ciel).
   ============================================================ */
IF COL_LENGTH('dbo.Utilisateur_App', 'sel') IS NULL
  ALTER TABLE dbo.Utilisateur_App ADD sel VARBINARY(16) NULL;
IF COL_LENGTH('dbo.Utilisateur_App', 'mdp_hash') IS NULL
  ALTER TABLE dbo.Utilisateur_App ADD mdp_hash VARBINARY(64) NULL;
GO
-- C1 + C2 + C3 : sel, hash, puis suppression du clair (seulement si le clair existe encore)
IF COL_LENGTH('dbo.Utilisateur_App', 'mot_de_passe') IS NOT NULL
BEGIN
  UPDATE dbo.Utilisateur_App SET sel = CRYPT_GEN_RANDOM(16);
  EXEC (N'
    UPDATE dbo.Utilisateur_App
    SET mdp_hash = HASHBYTES(''SHA2_512'', sel + CAST(mot_de_passe AS VARBINARY(50)));
    ALTER TABLE dbo.Utilisateur_App DROP COLUMN mot_de_passe;');
END
ELSE
  PRINT 'C : mots de passe deja haches';
GO

/* ============================================================
   PARTIE D - Masquage dynamique des donnees (F6 + salaires)
   Rejouable : appliquer un masque sur une colonne deja masquee
   le remplace simplement par le meme.
   Attention : db_owner et sysadmin voient toujours les vraies valeurs
   (ils ont UNMASK implicitement). Le masquage complete les droits
   de P2, il ne les remplace pas.
   ============================================================ */
ALTER TABLE dbo.Client  ALTER COLUMN cin       ADD MASKED WITH (FUNCTION = 'partial(2,"XXXXXX",0)');
ALTER TABLE dbo.Client  ALTER COLUMN telephone ADD MASKED WITH (FUNCTION = 'partial(2,"XXXXXX",2)');
ALTER TABLE dbo.Client  ALTER COLUMN email     ADD MASKED WITH (FUNCTION = 'email()');
ALTER TABLE dbo.Employe ALTER COLUMN salaire   ADD MASKED WITH (FUNCTION = 'default()');
GO
-- Liste des colonnes masquees (capture pour le rapport)
SELECT OBJECT_NAME(object_id) AS table_, name AS colonne, masking_function
FROM sys.masked_columns;
GO

/* ============================================================
   PARTIE E - TESTS (captures d'ecran pour le rapport)
   Rejouables a volonte : ils ne modifient rien.
   ============================================================ */
-- E1. En tant qu'admin (toi) : dechiffrement autorise
OPEN SYMMETRIC KEY Cle_Colonnes DECRYPTION BY CERTIFICATE Cert_Colonnes;
SELECT TOP 3 id_carte, num_carte_masque,
       CONVERT(VARCHAR(19), DECRYPTBYKEY(num_carte_chiffre)) AS num_carte_dechiffre
FROM dbo.Carte;
CLOSE SYMMETRIC KEY Cle_Colonnes;
GO
-- E2. Verification d'un mot de passe par comparaison de hash (1 ligne = mot de passe correct)
SELECT login, role_app
FROM dbo.Utilisateur_App
WHERE login = 'admin'
  AND mdp_hash = HASHBYTES('SHA2_512', sel + CAST('admin123' AS VARBINARY(50)));
GO
-- E3. Sans ouvrir la cle : la colonne est illisible et DECRYPTBYKEY renvoie NULL
SELECT TOP 3 id_carte, num_carte_chiffre,
       CONVERT(VARCHAR(19), DECRYPTBYKEY(num_carte_chiffre)) AS sans_cle   -- NULL
FROM dbo.Carte;
GO
-- E4. Vrai guichetier (role r_guichetier de P2), a travers SA vue :
--     telephone et email s'affichent masques (il n'est plus db_owner)
EXECUTE AS USER = 'u_guich1';
SELECT TOP 3 USER_NAME() AS identite, nom, prenom, telephone, email
FROM guichet.v_contacts_clients;
REVERT;
GO
-- E5. Le guichetier tente de lire la table Carte directement : refuse (DENY de P2)
EXECUTE AS USER = 'u_guich1';
BEGIN TRY
  SELECT TOP 3 num_carte_masque FROM dbo.Carte;
END TRY
BEGIN CATCH
  SELECT USER_NAME() AS identite, ERROR_MESSAGE() AS acces_refuse;
END CATCH
REVERT;
GO
