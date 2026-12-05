/* ============================================================
   BanqueZT - 21 : Strategie de sauvegarde (regle 3-2-1-1-0)
   Projet Zero Trust - Securite des bases de donnees
   Auteur : P3   Etape : 5
   Pre-requis : 00 -> identites-roles -> schemas-vues-procedures (P2) -> 20
                Dossiers crees a la main :
                  C:\SQLBackups         support 1 (sauvegardes)
                  C:\SQLBackups_Miroir  support 2 (dans la demo, un 2e dossier ;
                                        en production : disque externe, NAS ou cle USB
                                        -> changer le chemin ci-dessous, ex. E:\SQLBackups\)
                  C:\SQLKeys            coffre des certificats, SEPARE des sauvegardes
   Rejouable : OUI (IF NOT EXISTS, CREATE OR ALTER, un nouveau fichier par sauvegarde)
   Failles corrigees : F10 (aucune sauvegarde), F11 (mode SIMPLE),
                       F12 (PAGE_VERIFY NONE)

   Ce que fait ce script :
     1. Configuration de la base : mode FULL + CHECKSUM
     2. Certificat dedie aux sauvegardes (separation des cles)
     3. Procedure de sauvegarde reutilisable (manuel + SQL Server Agent) :
          - un fichier par sauvegarde, horodate (historique, pas d'ecrasement)
          - ecrite sur 2 supports en meme temps (MIRROR TO)
          - chiffree (AES-256) + CHECKSUM + compression
          - verifiee sur les 2 supports (RESTORE VERIFYONLY)
     4. Demonstration : complete -> activite -> differentielle -> activite -> journal
     5. Preuves pour le rapport

   Regle 3-2-1-1-0 (cours, partie 6) :
     3 copies   : la base + support 1 + support 2                -> ce script
     2 supports : C:\SQLBackups + support miroir                 -> ce script (MIRROR TO)
     1 hors site: copie du support miroir vers le Cloud          -> procedure d'exploitation
     1 hors ligne/immuable : support miroir debranche apres copie -> procedure d'exploitation
     0 erreur   : RESTORE VERIFYONLY + test de restauration (22)  -> ce script + 22
   ============================================================ */
USE master;
GO
-- 0. Securite : on s'arrete si la base n'existe pas
IF DB_ID('BanqueZT') IS NULL
BEGIN
  RAISERROR('BanqueZT n''existe pas : executer d''abord 00, P2 puis 20.', 16, 1);
  SET NOEXEC ON;   -- n'execute plus rien jusqu'a la fin du script
END
GO

/* ============================================================
   PARTIE 1 - Configuration de la base
   ============================================================ */
-- FULL = chaque modification reste dans le journal jusqu'a sa sauvegarde
--        -> sauvegardes du journal + restauration a un instant precis (point-in-time)
ALTER DATABASE BanqueZT SET RECOVERY FULL;
-- CHECKSUM = chaque page recoit une somme de controle -> corruption detectee
ALTER DATABASE BanqueZT SET PAGE_VERIFY CHECKSUM;
GO

/* ============================================================
   PARTIE 2 - Certificat dedie au chiffrement des sauvegardes
   Pourquoi un 2e certificat alors que le TDE chiffre deja les sauvegardes ?
     - separation des cles : voler la cle TDE ne suffit pas pour lire les sauvegardes ;
     - les sauvegardes restent chiffrees meme si un jour le TDE est desactive.
   ============================================================ */
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'Cert_Sauvegarde')
  CREATE CERTIFICATE Cert_Sauvegarde WITH SUBJECT = 'Chiffrement des sauvegardes BanqueZT';
ELSE
  PRINT '2 : certificat de sauvegarde deja present';
GO
BEGIN TRY
  BACKUP CERTIFICATE Cert_Sauvegarde
    TO FILE = 'C:\SQLKeys\Cert_Sauvegarde.cer'
    WITH PRIVATE KEY (
      FILE = 'C:\SQLKeys\Cert_Sauvegarde.pvk',
      ENCRYPTION BY PASSWORD = 'CertSauv#BanqueZT_2026!'
    );
  PRINT '2 : certificat de sauvegarde exporte dans C:\SQLKeys';
END TRY
BEGIN CATCH
  PRINT '2 : export du certificat non refait -> ' + ERROR_MESSAGE();
  PRINT '    (normal si les fichiers existent deja ; "error 5" = acces refuse au dossier)';
END CATCH
GO

/* ============================================================
   PARTIE 3 - Procedure de sauvegarde reutilisable
   La meme procedure sert pour la demo (partie 4) et pour les
   travaux planifies de SQL Server Agent (script 23).
   Exemple : EXEC master.dbo.usp_Sauvegarde_BanqueZT @type = 'LOG';
   ============================================================ */
CREATE OR ALTER PROCEDURE dbo.usp_Sauvegarde_BanqueZT
  @type              VARCHAR(4),                              -- 'FULL', 'DIFF' ou 'LOG'
  @dossier_principal NVARCHAR(200) = N'C:\SQLBackups\',        -- support 1
  @dossier_miroir    NVARCHAR(200) = N'C:\SQLBackups_Miroir\'  -- support 2
AS
BEGIN
  SET NOCOUNT ON;
  IF @type NOT IN ('FULL', 'DIFF', 'LOG')
    THROW 50010, 'Type de sauvegarde invalide : FULL, DIFF ou LOG.', 1;

  -- Nom unique : BanqueZT_<TYPE>_<AAAAMMJJ_HHMMSS_mmm>.<bak|trn>
  DECLARE @horodatage NVARCHAR(30)  = FORMAT(SYSDATETIME(), 'yyyyMMdd_HHmmss_fff');
  DECLARE @extension  NVARCHAR(4)   = CASE WHEN @type = 'LOG' THEN N'.trn' ELSE N'.bak' END;
  DECLARE @nom        NVARCHAR(200) = N'BanqueZT_' + @type + N'_' + @horodatage + @extension;
  DECLARE @fichier1   NVARCHAR(400) = @dossier_principal + @nom;
  DECLARE @fichier2   NVARCHAR(400) = @dossier_miroir    + @nom;
  DECLARE @libelle    NVARCHAR(128) = N'BanqueZT ' + @type + N' ' + @horodatage;

  -- FORMAT : cree un nouveau jeu de supports miroir (obligatoire avec MIRROR TO)
  IF @type = 'FULL'
    BACKUP DATABASE BanqueZT
      TO DISK = @fichier1  MIRROR TO DISK = @fichier2
      WITH FORMAT, CHECKSUM, COMPRESSION,
           ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = Cert_Sauvegarde),
           NAME = @libelle;
  ELSE IF @type = 'DIFF'
    BACKUP DATABASE BanqueZT
      TO DISK = @fichier1  MIRROR TO DISK = @fichier2
      WITH DIFFERENTIAL, FORMAT, CHECKSUM, COMPRESSION,
           ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = Cert_Sauvegarde),
           NAME = @libelle;
  ELSE
    BACKUP LOG BanqueZT
      TO DISK = @fichier1  MIRROR TO DISK = @fichier2
      WITH FORMAT, CHECKSUM, COMPRESSION,
           ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = Cert_Sauvegarde),
           NAME = @libelle;

  -- "0 erreur" : chaque copie est relue et controlee
  RESTORE VERIFYONLY FROM DISK = @fichier1 WITH CHECKSUM;
  RESTORE VERIFYONLY FROM DISK = @fichier2 WITH CHECKSUM;

  SELECT @type AS type_sauvegarde, @fichier1 AS support_1, @fichier2 AS support_2,
         'verifiee (2 copies)' AS controle;
END;
GO

/* ============================================================
   PARTIE 4 - Demonstration de la chaine de sauvegarde
   (en production, ces 3 appels sont lances par SQL Server Agent : script 23)
   ============================================================ */
-- 4a. Sauvegarde COMPLETE : la base de toute la chaine
EXEC dbo.usp_Sauvegarde_BanqueZT @type = 'FULL';
GO
-- 4b. Activite simulee des clients : un depot (via la procedure de P2)
USE BanqueZT;
EXECUTE AS USER = 'u_guich1';
EXEC guichet.sp_depot @num_compte = 1000, @montant = 1111;
REVERT;
GO
-- 4c. Sauvegarde DIFFERENTIELLE : ce qui a change depuis la complete (le depot)
USE master;
EXEC dbo.usp_Sauvegarde_BanqueZT @type = 'DIFF';
GO
-- 4d. Activite simulee : le client retire ce qu'il a depose (solde inchange -> rejouable)
USE BanqueZT;
EXECUTE AS USER = 'u_guich1';
EXEC guichet.sp_retrait @num_compte = 1000, @montant = 1111;
REVERT;
GO
-- 4e. Sauvegarde du JOURNAL : ce qui a change depuis la derniere sauvegarde (le retrait)
USE master;
EXEC dbo.usp_Sauvegarde_BanqueZT @type = 'LOG';
GO

/* ============================================================
   PARTIE 5 - Preuves pour le rapport
   ============================================================ */
-- 5a. Configuration de la base (comparer avec l'audit de P1 : SIMPLE / NONE / 0)
SELECT name, recovery_model_desc, page_verify_option_desc, is_encrypted
FROM sys.databases WHERE name = 'BanqueZT';

-- 5b. Les 3 dernieres sauvegardes, avec leurs 2 copies (mirror 0 et 1)
--     type : D = complete, I = differentielle, L = journal
SELECT bs.type, bs.backup_finish_date, bmf.mirror, bmf.physical_device_name,
       bs.key_algorithm, bs.encryptor_type, bs.has_backup_checksums,
       CAST(bs.compressed_backup_size / 1024.0 / 1024 AS DECIMAL(10,2)) AS taille_Mo
FROM msdb.dbo.backupset bs
JOIN msdb.dbo.backupmediafamily bmf ON bmf.media_set_id = bs.media_set_id
WHERE bs.backup_set_id IN (SELECT TOP 3 backup_set_id FROM msdb.dbo.backupset
                           WHERE database_name = 'BanqueZT'
                           ORDER BY backup_set_id DESC)
ORDER BY bs.backup_set_id, bmf.mirror;
GO

SET NOEXEC OFF;   -- remet l'execution normale
GO
