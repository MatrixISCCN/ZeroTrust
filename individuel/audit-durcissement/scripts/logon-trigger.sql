/* ============================================================
   logon-trigger.sql (P4, etape 5d)
   Verification continue du contexte a chaque connexion :
   les comptes metier (u_*) ne peuvent pas se connecter hors des
   heures de travail. Les comptes sysadmin, dba_secu et app_banque
   ne sont pas concernes.

   ATTENTION : un trigger de connexion mal ecrit peut verrouiller
   tout le monde. Avant de lancer ce script :
     1) garder une session sysadmin DEJA OUVERTE dans une autre fenetre ;
     2) tester d'abord avec la fenetre horaire elargie ;
     3) retenir la commande de desactivation :
        DISABLE TRIGGER trg_logon_contexte ON ALL SERVER;
   En dernier recours : connexion DAC avec sqlcmd -A (mssql-tools18 sous
   Debian) et un compte sysadmin, par exemple :
     sqlcmd -A -S localhost -U sa -P '123' -C
   Le compte sa est reactive par base-vulnerable.sql (mot de passe de TP) :
   le changer ou le desactiver hors du cadre du TP.
   ============================================================ */
USE master;
GO
CREATE TRIGGER trg_logon_contexte
ON ALL SERVER
FOR LOGON
AS
BEGIN
  DECLARE @heure INT = DATEPART(HOUR, GETDATE());
  -- Fenetre autorisee : 07h00 a 19h59. Pour tester : remplacer par 0 et 24 (jamais bloque).
  IF IS_SRVROLEMEMBER('sysadmin') = 0
     AND ORIGINAL_LOGIN() LIKE 'u[_]%'
     AND (@heure < 7 OR @heure >= 20)
    ROLLBACK;
END;
GO

-- Verification : le trigger existe et est actif
SELECT name, is_disabled FROM sys.server_triggers WHERE name = 'trg_logon_contexte';
GO

-- Pour prouver le blocage : se connecter en u_guich1 hors fenetre (ou reduire la fenetre
-- horaire le temps du test). La connexion refusee apparait dans le journal d'erreurs :
-- EXEC sp_readerrorlog 0, 1, 'Logon failed for login';
-- Retour a la normale : DISABLE TRIGGER trg_logon_contexte ON ALL SERVER;
