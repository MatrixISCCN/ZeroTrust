/* ============================================================
   durcissement.sql (P4, etape 5d)
   Identites privilegiees, surface d'attaque, options de la base.
   Prerequis : scripts de P2 executes (le schema guichet doit exister).
   A lancer en sysadmin.
   Mots de passe de TP : en production, coffre a secrets.
   ============================================================ */
USE master;
GO
SET NOCOUNT ON;

-- 1) Administrateur nominatif AVANT de neutraliser sa (on ne se coupe pas l'acces)
IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'adm_projet')
  CREATE LOGIN adm_projet WITH PASSWORD = 'Adm!Pr0jet#2026Zt', CHECK_POLICY = ON, CHECK_EXPIRATION = ON;
ALTER SERVER ROLE sysadmin ADD MEMBER adm_projet;
GO

-- 2) sa : desactive (retrouve par son SID, meme s'il a ete renomme)
DECLARE @sa SYSNAME = (SELECT name FROM sys.server_principals WHERE sid = 0x01);
DECLARE @cmd NVARCHAR(MAX) = 'ALTER LOGIN ' + QUOTENAME(@sa) + ' DISABLE';
EXEC (@cmd);
GO

-- 3) Compte applicatif : fin du sysadmin, mot de passe fort, droits minimaux
ALTER SERVER ROLE sysadmin DROP MEMBER app_banque;
ALTER LOGIN app_banque WITH PASSWORD = 'App!B@nque#2026Zt', CHECK_POLICY = ON, CHECK_EXPIRATION = ON;
GO
USE BanqueZT;
GO
CREATE USER app_banque FOR LOGIN app_banque;
GRANT EXECUTE ON SCHEMA::guichet TO app_banque;      -- l'application n'appelle que les procedures du guichet
GO

-- 4) Surface d'attaque du serveur : fonctions dangereuses fermees
USE master;
GO
EXEC sp_configure 'show advanced options', 1;          RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 0;                    RECONFIGURE;
EXEC sp_configure 'Ole Automation Procedures', 0;      RECONFIGURE;
EXEC sp_configure 'clr enabled', 0;                    RECONFIGURE;
GO
/* Note Linux : sp_configure accepte ces valeurs et les tests T16 les lisent
   (0 / 0 / 0), mais xp_cmdshell et Ole Automation Procedures ne sont pas
   supportes a l'execution sur SQL Server sous Linux, meme lorsque l'option
   est a 1. La desactivation reste la bonne pratique d'audit. */

-- 5) Options de la base
ALTER DATABASE BanqueZT SET TRUSTWORTHY OFF;
ALTER DATABASE BanqueZT SET PAGE_VERIFY CHECKSUM;
GO

-- 6) Droits du compte d'administration securite (moindre privilege, niveau serveur)
GRANT ALTER ANY SERVER AUDIT TO dba_secu;
GRANT VIEW SERVER STATE      TO dba_secu;
GO

-- 7) Verification
SELECT name, is_disabled FROM sys.server_principals WHERE sid = 0x01;                 -- sa : is_disabled = 1
SELECT m.name AS membre_sysadmin
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id AND r.name = 'sysadmin'
JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id;             -- app_banque absent
SELECT name, value_in_use FROM sys.configurations
WHERE name IN ('xp_cmdshell','Ole Automation Procedures','clr enabled');               -- 0 / 0 / 0
SELECT name, is_trustworthy_on, page_verify_option_desc FROM sys.databases WHERE name = 'BanqueZT';
GO

/* ---------- Hors T-SQL (a documenter avec captures, sous Linux) ----------
   - Authentification : authentification SQL avec mots de passe forts, ou
     Kerberos/AD (MFA via l'annuaire) ; eviter tout compte applicatif sysadmin
   - Pare-feu Linux : port 1433 ouvert uniquement vers l'IP du serveur applicatif
       ufw : sudo ufw allow from <IP_APPLICATIF> to any port 1433 proto tcp
       nftables : ajouter la regle equivalente dans la table inet filter
   - Aucune exposition de l'instance a Internet
   - Environnements prod / preprod / dev separes */
