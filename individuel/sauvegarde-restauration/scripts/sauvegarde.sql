/* ============================================================
   sauvegarde.sql (P3, etape 5c)
   Objectifs : RPO = 15 min, RTO = 1 h.
   Strategie : FULL chaque semaine + DIFF chaque nuit + LOG toutes
   les 15 min. Regle 3-2-1-1-0 : 3 copies, 2 supports, 1 hors site,
   1 copie hors ligne/immuable, 0 erreur (restauration testee).
   Ici : une chaine complete pour la demonstration.
   Prerequis : dossier /var/opt/mssql/BanqueZT/Backup (compte mssql),
   scripts de P2 executes. Creer les dossiers avec setup-linux.sh.
   ============================================================ */
USE master;
GO
-- Linux : creer le parent puis le sous-dossier (xp_create_subdir ne cree pas toute l'arborescence)
EXEC master.sys.xp_create_subdir N'/var/opt/mssql/BanqueZT';
EXEC master.sys.xp_create_subdir N'/var/opt/mssql/BanqueZT/Backup';
GO
-- Le mode FULL est necessaire pour sauvegarder le journal et restaurer a un instant precis
ALTER DATABASE BanqueZT SET RECOVERY FULL;
GO

-- 1) Sauvegarde complete : debut de la chaine (indispensable apres passage en FULL)
BACKUP DATABASE BanqueZT
  TO DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_FULL.bak'
  WITH INIT, CHECKSUM, STATS = 25;
GO
-- Donnees modifiees entre les sauvegardes (pour la demonstration)
EXEC BanqueZT.guichet.sp_depot 1000, 500;
GO

-- 2) Sauvegarde differentielle : modifications depuis la derniere complete
BACKUP DATABASE BanqueZT
  TO DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_DIFF.bak'
  WITH DIFFERENTIAL, INIT, CHECKSUM, STATS = 25;
GO
EXEC BanqueZT.guichet.sp_depot 1001, 300;
GO

-- 3) Sauvegarde du journal des transactions
BACKUP LOG BanqueZT
  TO DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_LOG.trn'
  WITH INIT, CHECKSUM, STATS = 25;
GO
EXEC BanqueZT.guichet.sp_depot 1002, 200;      -- operation posterieure au journal : sera recuperee par la sauvegarde de queue
GO

-- 4) Verification : les sauvegardes sont lisibles (le "0 erreur" de la regle 3-2-1-1-0)
RESTORE VERIFYONLY FROM DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_FULL.bak' WITH CHECKSUM;
RESTORE VERIFYONLY FROM DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_DIFF.bak' WITH CHECKSUM;
RESTORE VERIFYONLY FROM DISK = N'/var/opt/mssql/BanqueZT/Backup/BanqueZT_LOG.trn'  WITH CHECKSUM;
GO

-- 5) Chaine de sauvegarde enregistree (D = complete, I = differentielle, L = journal)
SELECT database_name, type, backup_start_date, backup_finish_date, has_backup_checksums
FROM msdb.dbo.backupset
WHERE database_name = 'BanqueZT'
ORDER BY backup_finish_date;
GO

/* ---------- Automatisation (bonne pratique du cours, sous Linux) ----------
   SQL Server Agent sous Linux : activer le service puis creer les 3 jobs
     sudo /opt/mssql/bin/mssql-conf set sqlagent.enabled true
     sudo systemctl restart mssql-server
     (verifier ensuite : sudo systemctl status mssql-server)
     - FULL  : dimanche 02:00
     - DIFF  : chaque nuit 02:00
     - LOG   : toutes les 15 minutes
   Alternative sans Agent (edition Express) : cron ou systemd timer qui appelle
   sqlcmd -S localhost -U sa -C -Q "BACKUP DATABASE BanqueZT TO DISK = ...".
   Exemple de crontab (toutes les 15 minutes) :
     0,15,30,45 * * * * /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -C -Q "BACKUP LOG BanqueZT TO DISK = '/var/opt/mssql/BanqueZT/Backup/BanqueZT_LOG.trn' WITH INIT, CHECKSUM"
   Copies : un disque externe, un stockage distant/cloud, une copie hors ligne.
   Les fichiers .bak/.trn ne vont jamais dans Git. */
