USE master;
GO
SET NOCOUNT ON;

-- F1/F2 : sa actif ? politique de mot de passe ?
SELECT name, is_disabled, is_policy_checked, is_expiration_checked
FROM sys.sql_logins
ORDER BY name;

-- F3 : qui est sysadmin ? (app_banque ne devrait pas l'etre)
SELECT m.name AS membre_sysadmin
FROM sys.server_role_members rm
JOIN sys.server_principals r ON r.principal_id = rm.role_principal_id AND r.name = 'sysadmin'
JOIN sys.server_principals m ON m.principal_id = rm.member_principal_id;

-- F11/F12 : proprietes de la base (mode de recuperation, page verify, trustworthy, proprietaire, TDE)
SELECT name, recovery_model_desc, page_verify_option_desc, is_trustworthy_on,
       SUSER_SNAME(owner_sid) AS proprietaire, is_encrypted
FROM sys.databases
WHERE name = 'BanqueZT';

-- F13 : surface d'attaque du serveur (value_in_use = 1 : active)
SELECT name, value_in_use
FROM sys.configurations
WHERE name IN ('xp_cmdshell', 'Ole Automation Procedures', 'clr enabled', 'remote access');

-- F14 : chiffrement TDE (resultat vide = base non chiffree)
SELECT DB_NAME(database_id) AS bd, encryption_state
FROM sys.dm_database_encryption_keys;

-- F15 : audit actif ? (resultat vide = aucun audit)
SELECT name, is_state_enabled FROM sys.server_audits;

-- F10 : sauvegardes existantes ? (resultat vide = aucune sauvegarde)
SELECT TOP 5 database_name, type, backup_finish_date
FROM msdb.dbo.backupset
WHERE database_name = 'BanqueZT'
ORDER BY backup_finish_date DESC;
GO

USE BanqueZT;
GO
-- F4 : membres des roles de la base (tout le monde est db_owner)
USE BanqueZT;
GO
SELECT DB_NAME() AS base_actuelle, r.name AS role_bd, m.name AS membre
FROM sys.database_role_members rm
JOIN sys.database_principals r ON rm.role_principal_id = r.principal_id
JOIN sys.database_principals m ON rm.member_principal_id = m.principal_id
ORDER BY r.name, m.name;

-- F5 : permissions explicites, dont celles du compte invite (guest)
SELECT pr.name AS beneficiaire, pe.permission_name, pe.state_desc, OBJECT_NAME(pe.major_id) AS objet
FROM sys.database_permissions pe
JOIN sys.database_principals pr ON pe.grantee_principal_id = pr.principal_id
WHERE pr.name IN ('guest', 'public') OR pe.permission_name IN ('SELECT', 'CONNECT');
GO
     --Pour une capture lisible, on utilise cette requête filtrée, qui doit afficher ces deux lignes :
USE BanqueZT;
GO
SELECT pr.name AS beneficiaire, pe.permission_name, pe.state_desc, OBJECT_NAME(pe.major_id) AS objet
FROM sys.database_permissions pe
JOIN sys.database_principals pr ON pe.grantee_principal_id = pr.principal_id
WHERE pr.name = 'guest';
-- F5 + F6 : preuve concrete - lecture anonyme (guest) et lecture par un guichetier
EXECUTE AS USER = 'guest';
SELECT TOP 3 USER_NAME() AS identite, nom, prenom, cin, telephone FROM dbo.Client;
REVERT;

EXECUTE AS USER = 'u_guich1';
SELECT USER_NAME() AS identite;
SELECT TOP 3 cin, telephone, email FROM dbo.Client;                      -- F6 : donnees personnelles en clair
SELECT TOP 3 num_carte, cvv FROM dbo.Carte;                              -- F7 : carte et CVV en clair
SELECT TOP 3 login, mot_de_passe FROM dbo.Utilisateur_App;               -- F8 : mots de passe en clair
SELECT TOP 3 nom, salaire FROM dbo.Employe;                              -- salaires visibles de tous
REVERT;
GO
-- F9 : procedures vulnerables a l'injection SQL
EXEC dbo.sp_login_app 'admin''--', 'nimporte';                -- connexion sans mot de passe
EXEC dbo.sp_recherche_client 'x'' OR 1=1 --';                 -- tous les clients sont renvoyes
GO