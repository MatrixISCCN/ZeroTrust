/* ============================================================
   audit.sql (P4, etape 5d)
   Surveillance et tracabilite : SQL Server Audit.
   Prerequis : dossier /var/opt/mssql/BanqueZT/Audit (droit
   d'ecriture pour le compte de service mssql). A lancer en sysadmin.
   Creer les dossiers avec setup-linux.sh (racine).
   Les fichiers .sqlaudit ne vont jamais dans Git.
   ============================================================ */
USE master;
GO
-- Linux : creer le parent puis le sous-dossier (xp_create_subdir ne cree pas toute l'arborescence)
EXEC master.sys.xp_create_subdir N'/var/opt/mssql/BanqueZT';
EXEC master.sys.xp_create_subdir N'/var/opt/mssql/BanqueZT/Audit';
GO

-- 1) Audit serveur : destination = fichiers
CREATE SERVER AUDIT Audit_Banque
TO FILE (FILEPATH = '/var/opt/mssql/BanqueZT/Audit/', MAXSIZE = 50 MB, MAX_ROLLOVER_FILES = 10)
WITH (ON_FAILURE = CONTINUE);
GO
ALTER SERVER AUDIT Audit_Banque WITH (STATE = ON);
GO

-- 2) Specification serveur : connexions, comptes, roles
CREATE SERVER AUDIT SPECIFICATION Spec_Serveur
FOR SERVER AUDIT Audit_Banque
  ADD (FAILED_LOGIN_GROUP),
  ADD (SUCCESSFUL_LOGIN_GROUP),
  ADD (SERVER_PRINCIPAL_CHANGE_GROUP),
  ADD (SERVER_ROLE_MEMBER_CHANGE_GROUP),
  ADD (AUDIT_CHANGE_GROUP)
WITH (STATE = ON);
GO

-- 3) Specification de base : acces aux donnees sensibles et changements de droits
USE BanqueZT;
GO
CREATE DATABASE AUDIT SPECIFICATION Spec_BD
FOR SERVER AUDIT Audit_Banque
  ADD (SELECT, INSERT, UPDATE, DELETE ON OBJECT::dbo.Client           BY public),
  ADD (SELECT, INSERT, UPDATE, DELETE ON OBJECT::dbo.Carte            BY public),
  ADD (SELECT, INSERT, UPDATE, DELETE ON OBJECT::dbo.Compte           BY public),
  ADD (SELECT, INSERT, UPDATE, DELETE ON OBJECT::dbo.Operation        BY public),
  ADD (SELECT, INSERT, UPDATE, DELETE ON OBJECT::dbo.Utilisateur_App  BY public),
  ADD (DATABASE_ROLE_MEMBER_CHANGE_GROUP),
  ADD (DATABASE_PERMISSION_CHANGE_GROUP),
  ADD (SCHEMA_OBJECT_PERMISSION_CHANGE_GROUP),
  ADD (SCHEMA_OBJECT_CHANGE_GROUP)
WITH (STATE = ON);
GO

-- 4) Etat de l'audit
USE master;
GO
SELECT name, is_state_enabled FROM sys.server_audits;
SELECT name, is_state_enabled FROM sys.server_audit_specifications;
GO

-- 5) Lecture des journaux (succeeded = 0 : tentative REFUSEE ; les heures sont en UTC)
SELECT event_time, action_id, succeeded, server_principal_name, database_principal_name,
       object_name, statement
FROM sys.fn_get_audit_file('/var/opt/mssql/BanqueZT/Audit/*.sqlaudit', NULL, NULL)
ORDER BY event_time DESC;
GO

-- 6) Surveillance : echecs de connexion et acces refuses des 60 dernieres minutes (a lancer regulierement)
SELECT action_id, COUNT(*) AS nb, MIN(event_time) AS premier, MAX(event_time) AS dernier
FROM sys.fn_get_audit_file('/var/opt/mssql/BanqueZT/Audit/*.sqlaudit', NULL, NULL)
WHERE succeeded = 0
  AND event_time > DATEADD(MINUTE, -60, SYSUTCDATETIME())
GROUP BY action_id;
GO

/* Note : la lecture des fichiers d'audit est faite ici avec un compte sysadmin.
   Le role r_auditeur de la base ne donne pas ce droit serveur : a documenter comme limite
   (selon la version, des permissions serveur dediees a la lecture de l'audit existent). */
