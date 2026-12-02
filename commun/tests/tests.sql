/* ============================================================
   tests.sql (commun, etape 6) - tests T01 a T19
   A lancer en sysadmin, dans UNE SEULE session et UN SEUL onglet
   (VS Code extension MSSQL, ou sqlcmd -i tests.sql), apres tous les
   autres scripts. Executer tout le fichier d'un coup : la procedure
   temporaire #tester doit survivre entre les lots GO (comme #incident
   et #chrono dans restauration.sql). Faire une capture par test,
   identite visible.
   Remarque : EXECUTE AS USER teste les droits dans la base, pas
   le mot de passe. Pour T20, se connecter VRAIMENT avec u_guich1.
   ============================================================ */
USE BanqueZT;
GO
SET NOCOUNT ON;

-- Procedure d'aide : execute une requete sous l'identite d'un utilisateur et compare au resultat attendu
IF OBJECT_ID('tempdb..#tester') IS NOT NULL DROP PROCEDURE #tester;
GO
CREATE PROCEDURE #tester @id VARCHAR(10), @utilisateur SYSNAME, @requete NVARCHAR(MAX), @attendu VARCHAR(10) AS
BEGIN
  DECLARE @sql NVARCHAR(MAX) =
    N'USE BanqueZT; EXECUTE AS USER = ' + QUOTENAME(@utilisateur, '''') + N'; ' + @requete + N'; REVERT;';
  BEGIN TRY
    EXEC (@sql);
    IF @attendu = 'OK' PRINT @id + ' : OK (acces autorise, comme prevu)';
    ELSE               PRINT @id + ' : ECHEC (acces autorise alors qu''il devait etre refuse)';
  END TRY
  BEGIN CATCH
    IF @attendu = 'REFUSE' PRINT @id + ' : OK (refuse : ' + ERROR_MESSAGE() + ')';
    ELSE                   PRINT @id + ' : ECHEC (' + ERROR_MESSAGE() + ')';
  END CATCH
END;
GO

/* ---------- Acces et segmentation (P2) ---------- */
EXEC #tester 'T01', 'u_guich1',  N'SELECT * FROM dbo.Client',                          'REFUSE';   -- erreur 229
EXEC #tester 'T02', 'u_guich1',  N'SELECT TOP 5 * FROM guichet.v_comptes',             'OK';       -- sans CIN
EXEC #tester 'T03', 'u_guich1',  N'EXEC guichet.sp_depot 1000, 100',                   'OK';
SELECT TOP 1 id_op, num_compte, type_op, montant, id_employe FROM dbo.Operation ORDER BY id_op DESC;  -- id_employe = 1
EXEC #tester 'T04', 'u_guich1',  N'SELECT * FROM credit.v_tous_dossiers',              'REFUSE';
EXEC #tester 'T05', 'u_agent1',  N'SELECT COUNT(*) AS mes_dossiers FROM credit.v_mes_dossiers', 'OK';  -- attendu : 8
EXEC #tester 'T05b','u_agent1',  N'SELECT * FROM dbo.Pret',                            'REFUSE';
EXEC #tester 'T06', 'u_dir1',    N'SELECT COUNT(*) AS tous_dossiers FROM credit.v_tous_dossiers', 'OK'; -- attendu : 12
EXEC #tester 'T06b','u_dir1',    N'SELECT COUNT(*) AS comptes FROM guichet.v_comptes', 'OK';       -- heritage du role guichetier
EXEC #tester 'T07', 'u_compta1', N'SELECT TOP 5 * FROM compta.v_operations',           'OK';
EXEC #tester 'T07b','u_compta1', N'SELECT * FROM guichet.v_comptes',                   'REFUSE';
GO

/* ---------- Chiffrement et masquage (P3) ---------- */
-- T08 : le guichetier voit des coordonnees MASQUEES ; l'administrateur les voit en clair
EXEC #tester 'T08', 'u_guich1', N'SELECT TOP 3 nom, telephone, email FROM guichet.v_contacts_clients', 'OK';
SELECT TOP 3 nom, telephone, email FROM dbo.Client;                                  -- comparaison : clair
-- T09 : TDE actif, carte chiffree, CVV supprime, mots de passe hache
SELECT DB_NAME(database_id) AS bd, encryption_state FROM sys.dm_database_encryption_keys
WHERE database_id = DB_ID('BanqueZT');                                               -- attendu : 3
SELECT TOP 3 id_carte, num_carte_chiffre FROM dbo.Carte;                             -- binaire illisible
SELECT CASE WHEN COL_LENGTH('dbo.Carte', 'cvv') IS NULL THEN 'OK : cvv supprime' ELSE 'ECHEC' END AS t09_cvv,
       CASE WHEN COL_LENGTH('dbo.Utilisateur_App', 'mot_de_passe') IS NULL THEN 'OK : plus de mot de passe en clair' ELSE 'ECHEC' END AS t09_mdp;
GO

/* ---------- Audit (P4) ---------- */
-- T10 : les tentatives refusees de T01, T04, T05b, T07b apparaissent (succeeded = 0) ; heures en UTC
SELECT event_time, succeeded, server_principal_name, database_principal_name, object_name, statement
FROM sys.fn_get_audit_file('/var/opt/mssql/BanqueZT/Audit/*.sqlaudit', NULL, NULL)
WHERE succeeded = 0 AND event_time > DATEADD(MINUTE, -30, SYSUTCDATETIME())
ORDER BY event_time DESC;
-- T11 : faire d'abord UNE connexion avec un mauvais mot de passe (VS Code MSSQL ou sqlcmd, u_guich1), puis :
SELECT event_time, action_id, succeeded, server_principal_name
FROM sys.fn_get_audit_file('/var/opt/mssql/BanqueZT/Audit/*.sqlaudit', NULL, NULL)
WHERE action_id = 'LGIF'                                                             -- login failed
ORDER BY event_time DESC;
GO

/* ---------- Sauvegarde et restauration (P3) ---------- */
-- T12 : chaine de sauvegarde presente ; la restauration reussie se prouve avec restauration.sql
SELECT type, backup_finish_date, has_backup_checksums
FROM msdb.dbo.backupset WHERE database_name = 'BanqueZT' ORDER BY backup_finish_date;
SELECT recovery_model_desc FROM sys.databases WHERE name = 'BanqueZT';              -- FULL
GO

/* ---------- Injection SQL (P2) ---------- */
-- T13 : procedures vulnerables supprimees, version parametree inoffensive
SELECT CASE WHEN OBJECT_ID('dbo.sp_login_app') IS NULL AND OBJECT_ID('dbo.sp_recherche_client') IS NULL
            THEN 'OK : procedures vulnerables supprimees' ELSE 'ECHEC' END AS t13_procedures;
EXEC #tester 'T13', 'u_guich1', N'EXEC guichet.sp_recherche_client ''x'''' OR 1=1 --''', 'OK';  -- 0 ligne renvoyee
GO

/* ---------- Durcissement (P4) et autres controles ---------- */
USE master;
SELECT 'T14 sa desactive' AS test, name, is_disabled FROM sys.server_principals WHERE sid = 0x01;      -- 1
SELECT 'T15 sysadmin' AS test, m.name AS membre
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id AND r.name = 'sysadmin'
JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id;                               -- sans app_banque
SELECT 'T16 options serveur' AS test, name, value_in_use FROM sys.configurations
WHERE name IN ('xp_cmdshell','Ole Automation Procedures','clr enabled');                               -- 0 / 0 / 0
SELECT 'T17 base' AS test, is_trustworthy_on, page_verify_option_desc FROM sys.databases WHERE name = 'BanqueZT';  -- 0 / CHECKSUM
SELECT 'T18 trigger' AS test, name, is_disabled FROM sys.server_triggers WHERE name = 'trg_logon_contexte';
GO
USE BanqueZT;
-- T19 : guest sans acces ; separation des pouvoirs (0 ligne attendue)
SELECT 'T19 guest' AS test, pe.permission_name, pe.state_desc
FROM sys.database_permissions pe JOIN sys.database_principals pr ON pr.principal_id = pe.grantee_principal_id
WHERE pr.name = 'guest';
SELECT 'T19 conflit comptable/agent' AS test, m.name AS membre_en_conflit
FROM sys.database_role_members a
JOIN sys.database_principals ra ON ra.principal_id = a.role_principal_id AND ra.name = 'r_comptable'
JOIN sys.database_role_members b ON b.member_principal_id = a.member_principal_id
JOIN sys.database_principals rb ON rb.principal_id = b.role_principal_id AND rb.name = 'r_agent_credit'
JOIN sys.database_principals m ON m.principal_id = a.member_principal_id;
GO

/* T20 (manuel) : ouvrir une NOUVELLE connexion avec u_guich1 (mot de passe fort de identites-roles.sql)
   depuis VS Code (extension MSSQL) ou sqlcmd sous Debian, par exemple :
     sqlcmd -S localhost -U u_guich1 -P 'Gu!ch3t#2026Zt' -C -d BanqueZT
   executer SELECT USER_NAME(); puis SELECT * FROM dbo.Client; (refuse) - capture avec la fenetre de connexion. */
