/* ============================================================
   reset.sql - remet l'environnement a zero (P1)
   Supprime ce que les scripts du projet ont cree, puis rejouer
   base-vulnerable.sql. A lancer en sysadmin.
   ============================================================ */
USE master;
GO
-- 1) Trigger de connexion en premier (evite tout verrouillage)
IF EXISTS (SELECT 1 FROM sys.server_triggers WHERE name = 'trg_logon_contexte')
  DROP TRIGGER trg_logon_contexte ON ALL SERVER;
GO
-- 2) Audit serveur
IF EXISTS (SELECT 1 FROM sys.server_audit_specifications WHERE name = 'Spec_Serveur')
BEGIN
  ALTER SERVER AUDIT SPECIFICATION Spec_Serveur WITH (STATE = OFF);
  DROP SERVER AUDIT SPECIFICATION Spec_Serveur;
END
IF EXISTS (SELECT 1 FROM sys.server_audits WHERE name = 'Audit_Banque')
BEGIN
  ALTER SERVER AUDIT Audit_Banque WITH (STATE = OFF);
  DROP SERVER AUDIT Audit_Banque;
END
GO
-- 3) Base de donnees (la specification d'audit de la base part avec elle)
IF DB_ID('BanqueZT') IS NOT NULL
BEGIN
  ALTER DATABASE BanqueZT SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
  DROP DATABASE BanqueZT;
END
GO
-- 4) Logins du projet
DECLARE @logins TABLE (n SYSNAME);
INSERT @logins VALUES ('u_guich1'),('u_agent1'),('u_dir1'),('u_compta1'),('u_audit1'),('app_banque'),('dba_secu'),('adm_projet');
DECLARE @n SYSNAME, @cmd NVARCHAR(400);
DECLARE c CURSOR LOCAL FOR SELECT n FROM @logins;
OPEN c; FETCH c INTO @n;
WHILE @@FETCH_STATUS = 0
BEGIN
  IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = @n)
  BEGIN
    SET @cmd = N'DROP LOGIN ' + QUOTENAME(@n);
    EXEC (@cmd);
  END
  FETCH c INTO @n;
END
CLOSE c; DEALLOCATE c;
GO
-- 5) On garde volontairement Cert_TDE et la cle principale de master :
--    les fichiers .cer/.pvk sauvegardes restent coherents avec le certificat.
--    (ne pas supprimer la cle principale de master : d'autres TP peuvent en dependre)
PRINT 'Reset termine. Rejouer base-vulnerable.sql.';
