/* ============================================================
   BanqueZT - 22 : Incident et restauration (calcul du RPO et du RTO)
   Projet Zero Trust - Securite des bases de donnees
   Auteur : P3   Etape : 6
   Pre-requis : 21_sauvegarde.sql execute
   Rejouable : OUI (une nouvelle sauvegarde complete est faite a la fin)

   Scenario :
     1. Un client depose 500 DH APRES la derniere sauvegarde.
     2. Un attaquant supprime toutes les operations (l'incident).
     3. On sauvegarde la fin du journal (ce qui n'etait pas encore sauvegarde).
     4. On restaure : complete -> differentielle -> journaux -> fin du journal,
        en s'arretant (STOPAT) juste AVANT l'incident.
     5. On calcule le RPO et le RTO (cours, partie 6) :
          RPO = perte de donnees maximale admissible
          RTO = temps d'interruption maximum admissible

   En cas d'erreur au milieu, pour rendre la base utilisable :
     RESTORE DATABASE BanqueZT WITH RECOVERY;
     ALTER DATABASE BanqueZT SET MULTI_USER;
   ============================================================ */

/* ---------- ETAPE 1 : activite APRES la derniere sauvegarde ---------- */
-- Ce depot n'est dans AUCUN fichier de sauvegarde (seulement dans le journal actif)
USE BanqueZT;
GO
EXECUTE AS USER = 'u_guich1';
EXEC guichet.sp_depot @num_compte = 1000, @montant = 500;
REVERT;
GO

USE master;
GO
SET NOCOUNT ON;

DECLARE @nb_avant            INT;            -- nombre d'operations avant l'incident
DECLARE @nb_apres            INT;            -- nombre d'operations apres la restauration
DECLARE @heure_incident      DATETIME;       -- heure de l'attaque
DECLARE @derniere_sauvegarde DATETIME;       -- heure de la derniere sauvegarde avant l'attaque
DECLARE @debut_restau        DATETIME2(3);   -- debut du chrono (RTO)
DECLARE @fin_restau          DATETIME2(3);   -- fin du chrono (RTO)
DECLARE @id_full INT, @id_diff INT, @id_log INT;
DECLARE @fichier             NVARCHAR(400);
DECLARE @fichier_fin_journal NVARCHAR(400);

/* ---------- ETAPE 2 : etat juste avant l'incident ---------- */
SELECT @nb_avant = COUNT(*) FROM BanqueZT.dbo.Operation;
SELECT @derniere_sauvegarde = MAX(backup_finish_date)
FROM msdb.dbo.backupset WHERE database_name = 'BanqueZT';

WAITFOR DELAY '00:00:02';            -- petite marge de temps
SET @heure_incident = GETDATE();
WAITFOR DELAY '00:00:02';

SELECT @nb_avant AS nb_operations_avant_incident,
       @derniere_sauvegarde AS derniere_sauvegarde,
       @heure_incident AS heure_incident;

/* ---------- ETAPE 3 : L'INCIDENT ---------- */
DELETE FROM BanqueZT.dbo.Operation;
SELECT COUNT(*) AS nb_operations_apres_incident FROM BanqueZT.dbo.Operation;   -- 0

/* ---------- ETAPE 4 : debut de la restauration ---------- */
SET @debut_restau = SYSDATETIME();                         -- le chrono du RTO demarre

-- 4a. Deconnecter tout le monde
ALTER DATABASE BanqueZT SET SINGLE_USER WITH ROLLBACK IMMEDIATE;

-- 4b. Retrouver dans msdb (l'historique des sauvegardes) :
--     la derniere complete, puis la derniere differentielle faite apres elle
SELECT @id_full = MAX(backup_set_id) FROM msdb.dbo.backupset
WHERE database_name = 'BanqueZT' AND type = 'D';

SELECT @id_diff = MAX(backup_set_id) FROM msdb.dbo.backupset
WHERE database_name = 'BanqueZT' AND type = 'I' AND backup_set_id > @id_full;

-- 4c. Sauvegarde de la FIN DU JOURNAL : tout ce qui s'est passe depuis la
--     derniere sauvegarde (le depot de 500 DH ET la suppression).
--     NORECOVERY : la base passe en etat "restauration", plus personne n'y touche.
SET @fichier_fin_journal = N'C:\SQLBackups\BanqueZT_FINJOURNAL_'
                         + FORMAT(SYSDATETIME(), 'yyyyMMdd_HHmmss') + N'.trn';
BACKUP LOG BanqueZT TO DISK = @fichier_fin_journal
  WITH NORECOVERY, CHECKSUM, COMPRESSION,
       ENCRYPTION (ALGORITHM = AES_256, SERVER CERTIFICATE = Cert_Sauvegarde);

-- 4d. Restaurer la COMPLETE (NORECOVERY = d'autres fichiers vont suivre)
SELECT @fichier = f.physical_device_name
FROM msdb.dbo.backupmediafamily f
JOIN msdb.dbo.backupset b ON b.media_set_id = f.media_set_id
WHERE b.backup_set_id = @id_full AND f.mirror = 0;
PRINT 'Restauration de la complete : ' + @fichier;
RESTORE DATABASE BanqueZT FROM DISK = @fichier WITH NORECOVERY;

-- 4e. Restaurer la DIFFERENTIELLE (s'il y en a une)
IF @id_diff IS NOT NULL
BEGIN
  SELECT @fichier = f.physical_device_name
  FROM msdb.dbo.backupmediafamily f
  JOIN msdb.dbo.backupset b ON b.media_set_id = f.media_set_id
  WHERE b.backup_set_id = @id_diff AND f.mirror = 0;
  PRINT 'Restauration de la differentielle : ' + @fichier;
  RESTORE DATABASE BanqueZT FROM DISK = @fichier WITH NORECOVERY;
END

-- 4f. Restaurer TOUS les journaux qui suivent, un par un, dans l'ordre
--     (y compris la fin du journal, qui est le dernier).
--     STOPAT = on rejoue le journal jusqu'a l'heure de l'incident, pas plus loin.
SET @id_log = ISNULL(@id_diff, @id_full);
WHILE 1 = 1
BEGIN
  SET @fichier = NULL;
  SELECT @id_log = MIN(backup_set_id) FROM msdb.dbo.backupset
  WHERE database_name = 'BanqueZT' AND type = 'L' AND backup_set_id > @id_log;

  IF @id_log IS NULL BREAK;                -- plus de journal : on sort de la boucle

  SELECT @fichier = f.physical_device_name
  FROM msdb.dbo.backupmediafamily f
  JOIN msdb.dbo.backupset b ON b.media_set_id = f.media_set_id
  WHERE b.backup_set_id = @id_log AND f.mirror = 0;
  PRINT 'Restauration du journal : ' + @fichier;
  RESTORE LOG BanqueZT FROM DISK = @fichier WITH STOPAT = @heure_incident, NORECOVERY;
END

-- 4g. RECOVERY : fin de la restauration, la base redevient utilisable
RESTORE DATABASE BanqueZT WITH RECOVERY;
ALTER DATABASE BanqueZT SET MULTI_USER;

SET @fin_restau = SYSDATETIME();                           -- le chrono du RTO s'arrete

/* ---------- ETAPE 5 : calcul du RPO et du RTO ---------- */
SELECT @nb_apres = COUNT(*) FROM BanqueZT.dbo.Operation;

SELECT
  @nb_avant                AS nb_operations_avant_incident,
  @nb_apres                AS nb_operations_apres_restauration,
  @nb_avant - @nb_apres    AS operations_perdues,
  -- RPO sans la fin du journal = temps entre la derniere sauvegarde et l'incident
  DATEDIFF(SECOND, @derniere_sauvegarde, @heure_incident)
                           AS RPO_sans_fin_du_journal_secondes,
  -- RPO reel = ce qu'on a vraiment perdu
  CASE WHEN @nb_avant = @nb_apres
       THEN 'RPO reel = 0 (aucune donnee perdue)'
       ELSE 'Des donnees ont ete perdues' END
                           AS RPO_reel,
  -- RTO = duree pendant laquelle la base etait indisponible
  CAST(DATEDIFF(MILLISECOND, @debut_restau, @fin_restau) / 1000.0 AS DECIMAL(10,2))
                           AS RTO_secondes;

-- Le depot de 500 DH (fait APRES la derniere sauvegarde) est bien revenu
SELECT TOP 3 id_op, num_compte, type_op, montant, date_op
FROM BanqueZT.dbo.Operation ORDER BY id_op DESC;

-- La base est toujours chiffree
SELECT DB_NAME(database_id) AS bd, encryption_state
FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID('BanqueZT');
GO

/* ---------- ETAPE 6 : nouvelle sauvegarde complete ----------
   Bonne pratique : apres une restauration, on refait tout de suite une
   complete pour redemarrer une chaine de sauvegarde saine. */
EXEC master.dbo.usp_Sauvegarde_BanqueZT @type = 'FULL';
GO
