/* ============================================================
   identites-roles.sql (P2, etape 5a)
   Identite forte, moindre privilege, RBAC avec hierarchie.
   Les mots de passe ci-dessous sont des mots de passe DE TP :
   en production ils iraient dans un coffre a secrets.
   ============================================================ */
USE master;
GO
-- Identite forte : politique de mot de passe + expiration, comptes nominatifs
ALTER LOGIN u_guich1  WITH PASSWORD = 'Gu!ch3t#2026Zt',  CHECK_POLICY = ON, CHECK_EXPIRATION = ON;
ALTER LOGIN u_agent1  WITH PASSWORD = 'Ag3nt!Cred#2026', CHECK_POLICY = ON, CHECK_EXPIRATION = ON;
ALTER LOGIN u_dir1    WITH PASSWORD = 'D1r3ct#Bank2026', CHECK_POLICY = ON, CHECK_EXPIRATION = ON;
ALTER LOGIN u_compta1 WITH PASSWORD = 'C0mpt@!2026Zt',   CHECK_POLICY = ON, CHECK_EXPIRATION = ON;
ALTER LOGIN u_audit1  WITH PASSWORD = 'Aud1t!Zt#2026',   CHECK_POLICY = ON, CHECK_EXPIRATION = ON;

IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'dba_secu')
  CREATE LOGIN dba_secu WITH PASSWORD = 'Dba!S3cu#2026Zt', CHECK_POLICY = ON, CHECK_EXPIRATION = ON,
                             DEFAULT_DATABASE = BanqueZT;
GO

USE BanqueZT;
GO
-- Moindre privilege : retirer db_owner a tous les comptes metier
DECLARE @u SYSNAME, @cmd NVARCHAR(MAX);
DECLARE c CURSOR LOCAL FOR SELECT name FROM sys.database_principals WHERE name LIKE 'u[_]%';
OPEN c; FETCH c INTO @u;
WHILE @@FETCH_STATUS = 0
BEGIN
  SET @cmd = 'ALTER ROLE db_owner DROP MEMBER ' + QUOTENAME(@u);
  EXEC (@cmd);
  FETCH c INTO @u;
END
CLOSE c; DEALLOCATE c;
GO

IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'dba_secu')
  CREATE USER dba_secu FOR LOGIN dba_secu;
GO

-- Roles metier (RBAC)
CREATE ROLE r_guichetier;
CREATE ROLE r_agent_credit;
CREATE ROLE r_directeur;
CREATE ROLE r_comptable;
CREATE ROLE r_auditeur;
CREATE ROLE r_dba_secu;
GO

-- Hierarchie : r_directeur est senior de r_guichetier et r_agent_credit
-- (equivalent du GRANT role1 TO role2 du cours : il herite de tous leurs droits)
ALTER ROLE r_guichetier   ADD MEMBER r_directeur;
ALTER ROLE r_agent_credit ADD MEMBER r_directeur;

-- Affectation des utilisateurs aux roles
ALTER ROLE r_guichetier   ADD MEMBER u_guich1;
ALTER ROLE r_agent_credit ADD MEMBER u_agent1;
ALTER ROLE r_directeur    ADD MEMBER u_dir1;
ALTER ROLE r_comptable    ADD MEMBER u_compta1;
ALTER ROLE r_auditeur     ADD MEMBER u_audit1;
ALTER ROLE r_dba_secu     ADD MEMBER dba_secu;
GO

-- Verification 1 : plus aucun u_* dans db_owner, hierarchie en place
SELECT r.name AS role_bd, m.name AS membre
FROM sys.database_role_members rm
JOIN sys.database_principals r ON rm.role_principal_id = r.principal_id
JOIN sys.database_principals m ON rm.member_principal_id = m.principal_id
ORDER BY r.name, m.name;

-- Verification 2 : separation des pouvoirs (comptable et agent de credit exclusifs)
-- Resultat attendu : 0 ligne
SELECT m.name AS membre_en_conflit
FROM sys.database_role_members a
JOIN sys.database_principals ra ON ra.principal_id = a.role_principal_id AND ra.name = 'r_comptable'
JOIN sys.database_role_members b ON b.member_principal_id = a.member_principal_id
JOIN sys.database_principals rb ON rb.principal_id = b.role_principal_id AND rb.name = 'r_agent_credit'
JOIN sys.database_principals m ON m.principal_id = a.member_principal_id;
GO
