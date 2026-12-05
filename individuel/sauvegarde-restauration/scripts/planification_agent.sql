/* ============================================================
   BanqueZT - 23 : Automatisation des sauvegardes (SQL Server Agent)
   Projet Zero Trust - Securite des bases de donnees
   Auteur : P3   Etape : 5
   Pre-requis : 21_sauvegarde.sql execute (procedure master.dbo.usp_Sauvegarde_BanqueZT)
                + SQL Server Agent demarre
   Rejouable : OUI (chaque travail est supprime puis recree)

   Pourquoi : le cours (partie 6) cite l'oubli humain comme une des premieres
   causes d'echec des sauvegardes -> on automatise :
     - complete       : chaque dimanche a 02:00 (periode creuse)
     - differentielle : du lundi au samedi a 02:00
     - journal        : toutes les 15 minutes  -> RPO maximal = 15 minutes
   ============================================================ */
USE msdb;
GO

/* ---------- Travail 1 : sauvegarde COMPLETE ---------- */
IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = N'BanqueZT - Sauvegarde complete')
  EXEC msdb.dbo.sp_delete_job @job_name = N'BanqueZT - Sauvegarde complete';

EXEC msdb.dbo.sp_add_job      @job_name = N'BanqueZT - Sauvegarde complete';
EXEC msdb.dbo.sp_add_jobstep  @job_name = N'BanqueZT - Sauvegarde complete',
     @step_name = N'Sauvegarde', @database_name = N'master',
     @command = N'EXEC dbo.usp_Sauvegarde_BanqueZT @type = ''FULL'';',
     @retry_attempts = 2, @retry_interval = 5;          -- en cas d'echec : 2 essais de plus
EXEC msdb.dbo.sp_add_jobschedule @job_name = N'BanqueZT - Sauvegarde complete',
     @name = N'Dimanche 02:00',
     @freq_type = 8,                 -- 8 = chaque semaine
     @freq_interval = 1,             -- 1 = dimanche
     @freq_recurrence_factor = 1,    -- toutes les 1 semaine
     @active_start_time = 020000;    -- 02:00:00
EXEC msdb.dbo.sp_add_jobserver @job_name = N'BanqueZT - Sauvegarde complete';
GO

/* ---------- Travail 2 : sauvegarde DIFFERENTIELLE ---------- */
IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = N'BanqueZT - Sauvegarde differentielle')
  EXEC msdb.dbo.sp_delete_job @job_name = N'BanqueZT - Sauvegarde differentielle';

EXEC msdb.dbo.sp_add_job      @job_name = N'BanqueZT - Sauvegarde differentielle';
EXEC msdb.dbo.sp_add_jobstep  @job_name = N'BanqueZT - Sauvegarde differentielle',
     @step_name = N'Sauvegarde', @database_name = N'master',
     @command = N'EXEC dbo.usp_Sauvegarde_BanqueZT @type = ''DIFF'';',
     @retry_attempts = 2, @retry_interval = 5;
EXEC msdb.dbo.sp_add_jobschedule @job_name = N'BanqueZT - Sauvegarde differentielle',
     @name = N'Lundi a samedi 02:00',
     @freq_type = 8,                 -- chaque semaine
     @freq_interval = 126,           -- lundi(2)+mardi(4)+mercredi(8)+jeudi(16)+vendredi(32)+samedi(64)
     @freq_recurrence_factor = 1,
     @active_start_time = 020000;
EXEC msdb.dbo.sp_add_jobserver @job_name = N'BanqueZT - Sauvegarde differentielle';
GO

/* ---------- Travail 3 : sauvegarde du JOURNAL ---------- */
IF EXISTS (SELECT 1 FROM msdb.dbo.sysjobs WHERE name = N'BanqueZT - Sauvegarde du journal')
  EXEC msdb.dbo.sp_delete_job @job_name = N'BanqueZT - Sauvegarde du journal';

EXEC msdb.dbo.sp_add_job      @job_name = N'BanqueZT - Sauvegarde du journal';
EXEC msdb.dbo.sp_add_jobstep  @job_name = N'BanqueZT - Sauvegarde du journal',
     @step_name = N'Sauvegarde', @database_name = N'master',
     @command = N'EXEC dbo.usp_Sauvegarde_BanqueZT @type = ''LOG'';',
     @retry_attempts = 2, @retry_interval = 5;
EXEC msdb.dbo.sp_add_jobschedule @job_name = N'BanqueZT - Sauvegarde du journal',
     @name = N'Toutes les 15 minutes',
     @freq_type = 4,                 -- 4 = chaque jour
     @freq_interval = 1,             -- tous les 1 jour
     @freq_subday_type = 4,          -- 4 = en minutes
     @freq_subday_interval = 15,     -- toutes les 15 minutes
     @active_start_time = 000000;
EXEC msdb.dbo.sp_add_jobserver @job_name = N'BanqueZT - Sauvegarde du journal';
GO

/* ---------- Verification (capture pour le rapport) ---------- */
SELECT j.name AS travail, j.enabled AS actif, s.name AS planification
FROM msdb.dbo.sysjobs j
JOIN msdb.dbo.sysjobschedules js ON js.job_id = j.job_id
JOIN msdb.dbo.sysschedules s     ON s.schedule_id = js.schedule_id
WHERE j.name LIKE N'BanqueZT - Sauvegarde%'
ORDER BY j.name;
GO

/* Test immediat (facultatif) : lancer le travail du journal sans attendre 15 min
     EXEC msdb.dbo.sp_start_job @job_name = N'BanqueZT - Sauvegarde du journal';
   Puis : Explorateur d'objets > SQL Server Agent > Travaux > clic droit sur le
   travail > Afficher l'historique (coche verte = reussi).

   A decrire dans le rapport (hors SQL) :
     - copie hors site du dossier miroir vers le Cloud ;
     - copie hors ligne (disque debranche) contre les rancongiciels ;
     - suppression des sauvegardes de plus de 30 jours (retention) ;
     - alerte e-mail si un travail echoue.
*/
