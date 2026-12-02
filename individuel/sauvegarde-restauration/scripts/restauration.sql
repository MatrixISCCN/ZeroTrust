/* ============================================================
   restauration.sql (P3, etape 5c)
   Sinistre simule : suppression accidentelle de dbo.Operation.
   Reprise : sauvegarde de queue, puis FULL -> DIFF -> LOG -> queue,
   en s'arretant juste AVANT l'incident (STOPAT).
   A lancer en sysadmin, apres sauvegarde.sql, dans UNE SEULE session
   et UN SEUL onglet de requete (VS Code extension MSSQL, ou
   sqlcmd -i restauration.sql) : les tables temporaires #incident et
   #chrono doivent survivre entre les lots GO. Ne pas executer les lots
   dans des connexions ou onglets separes.
   ============================================================ */
USE master;
GO
SET NOCOUNT ON;

-- 0) Etat avant incident
SELECT COUNT(*) AS operations_avant_incident FROM BanqueZT.dbo.Operation;   -- attendu : 303
GO

-- 1) Reperer l'instant juste avant l'incident
IF OBJECT_ID('tempdb..#incident') IS NOT NULL DROP TABLE #incident;
SELECT SYSDATETIME() AS t_incident INTO #incident;
WAITFOR DELAY '00:00:02';
GO

-- 2) INCIDENT : suppression accidentelle (ou malveillante)
DROP TABLE BanqueZT.dbo.Operation;
GO
IF OBJECT_ID('tempdb..#chrono') IS NOT NULL DROP TABLE #chrono;
SELECT SYSDATETIME() AS debut_reprise INTO #chrono;     -- debut de la mesure du RTO
GO

-- 3) Sauvegarde de queue : capture tout ce qui est dans le journal, avant de restaurer
BACKUP LOG BanqueZT
  TO DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_LOG_TAIL.trn'
  WITH NO_TRUNCATE, INIT, CHECKSUM;
GO

-- 4) Restauration (un RESTORE sur une base ouverte exige un acces exclusif)
ALTER DATABASE BanqueZT SET SINGLE_USER WITH ROLLBACK IMMEDIATE;

-- NORECOVERY sur toutes les etapes sauf la derniere, sinon la chaine s'arrete
RESTORE DATABASE BanqueZT FROM DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_FULL.bak'
  WITH REPLACE, NORECOVERY, CHECKSUM;
RESTORE DATABASE BanqueZT FROM DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_DIFF.bak'
  WITH NORECOVERY, CHECKSUM;
RESTORE LOG BanqueZT FROM DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_LOG.trn'
  WITH NORECOVERY, CHECKSUM;

-- La sauvegarde de queue contient aussi le DROP TABLE : on s'arrete AVANT (point-in-time)
DECLARE @t DATETIME = (SELECT CAST(t_incident AS DATETIME) FROM #incident);
RESTORE LOG BanqueZT FROM DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_LOG_TAIL.trn'
  WITH STOPAT = @t, RECOVERY, CHECKSUM;
GO

-- 5) Verification
SELECT name, state_desc, user_access_desc FROM sys.databases WHERE name = 'BanqueZT';
SELECT COUNT(*) AS operations_apres_restauration FROM BanqueZT.dbo.Operation;   -- attendu : 303 (aucune perte)
SELECT DATEDIFF(SECOND, debut_reprise, SYSDATETIME()) AS RTO_mesure_secondes FROM #chrono;
GO

/* ---------- A noter dans le rapport ----------
   - RTO mesure : duree de la reprise (ligne ci-dessus), a comparer a l'objectif de 1 h.
   - RPO obtenu : 0 ici grace a la sauvegarde de queue. Sans elle, la perte pourrait aller
     jusqu'a la derniere sauvegarde du journal (objectif : 15 min).
   - Restauration sur une AUTRE instance : restaurer d'abord les certificats
     (CREATE CERTIFICATE ... FROM FILE ... WITH PRIVATE KEY), sinon la sauvegarde TDE
     est illisible.
   - Dans le support du cours, les RESTORE sont enchaines sans WITH NORECOVERY : le second
     RESTORE echouerait, car la base est deja remise en ligne apres le premier. */
