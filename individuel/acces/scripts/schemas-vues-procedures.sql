/* ============================================================
   schemas-vues-procedures.sql (P2, etape 5a)
   Micro-segmentation logique : les tables restent dans dbo et
   personne n'y a acces. On n'expose que des vues et procedures,
   toutes proprietaires dbo (chaine de propriete ininterrompue).
   ============================================================ */
USE BanqueZT;
GO

-- 1) Schemas (un CREATE SCHEMA doit etre seul dans son lot)
CREATE SCHEMA guichet AUTHORIZATION dbo;
GO
CREATE SCHEMA credit AUTHORIZATION dbo;
GO
CREATE SCHEMA compta AUTHORIZATION dbo;
GO

-- 2) Vues
-- Guichet : comptes sans CIN ni coordonnees
CREATE VIEW guichet.v_comptes AS
SELECT c.num_compte, cl.nom, cl.prenom, c.type_compte, c.solde
FROM dbo.Compte c
JOIN dbo.Client cl ON cl.id_client = c.id_client;
GO
-- Guichet : coordonnees clients (seront masquees par le chiffrement/masquage de P3)
CREATE VIEW guichet.v_contacts_clients AS
SELECT id_client, nom, prenom, telephone, email
FROM dbo.Client;
GO
-- Credit : "mes dossiers" - meme principe que la vue du medecin (CURRENT_USER)
CREATE VIEW credit.v_mes_dossiers AS
SELECT p.id_pret, cl.nom, cl.prenom, p.montant, p.taux, p.statut
FROM dbo.Pret p
JOIN dbo.Client cl ON cl.id_client = p.id_client
WHERE p.agent_login = CURRENT_USER;
GO
-- Credit : tous les dossiers (direction)
CREATE VIEW credit.v_tous_dossiers AS
SELECT p.id_pret, cl.nom, cl.prenom, p.montant, p.taux, p.statut, p.agent_login
FROM dbo.Pret p
JOIN dbo.Client cl ON cl.id_client = p.id_client;
GO
-- Compta : operations anonymisees (aucune identite client)
CREATE VIEW compta.v_operations AS
SELECT id_op, num_compte, type_op, montant, date_op
FROM dbo.Operation;
GO

-- 3) Procedures : operations atomiques et parametrees
CREATE PROCEDURE guichet.sp_depot @num_compte INT, @montant DECIMAL(15,2) AS
BEGIN
  SET NOCOUNT ON;
  SET XACT_ABORT ON;
  IF @montant <= 0 THROW 50001, 'Montant invalide', 1;
  DECLARE @emp INT = (SELECT id_employe FROM dbo.Employe WHERE login_sql = USER_NAME());  -- tracabilite
  BEGIN TRY
    BEGIN TRAN;
      UPDATE dbo.Compte SET solde = solde + @montant WHERE num_compte = @num_compte;
      IF @@ROWCOUNT = 0 THROW 50002, 'Compte inexistant', 1;
      INSERT dbo.Operation (num_compte, type_op, montant, id_employe)
      VALUES (@num_compte, 'DEPOT', @montant, @emp);
    COMMIT;
  END TRY
  BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK;
    THROW;
  END CATCH
END;
GO
CREATE PROCEDURE guichet.sp_retrait @num_compte INT, @montant DECIMAL(15,2) AS
BEGIN
  SET NOCOUNT ON;
  SET XACT_ABORT ON;
  IF @montant <= 0 THROW 50001, 'Montant invalide', 1;
  DECLARE @emp INT = (SELECT id_employe FROM dbo.Employe WHERE login_sql = USER_NAME());
  BEGIN TRY
    BEGIN TRAN;
      UPDATE dbo.Compte SET solde = solde - @montant WHERE num_compte = @num_compte;  -- CHECK(solde>=0) protege
      IF @@ROWCOUNT = 0 THROW 50002, 'Compte inexistant', 1;
      INSERT dbo.Operation (num_compte, type_op, montant, id_employe)
      VALUES (@num_compte, 'RETRAIT', @montant, @emp);
    COMMIT;
  END TRY
  BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK;
    THROW;
  END CATCH
END;
GO

-- 4) Fermer les acces anonymes (failles F5)
REVOKE SELECT ON dbo.Client FROM guest;
REVOKE CONNECT FROM guest;
GO

-- 5) Moindre privilege : DENY de securite sur dbo, puis GRANT minimaux
--    (les vues et procedures restent utilisables grace a la chaine de propriete)
DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::dbo TO public;
GO
GRANT SELECT  ON guichet.v_comptes          TO r_guichetier;
GRANT SELECT  ON guichet.v_contacts_clients TO r_guichetier;
GRANT EXECUTE ON guichet.sp_depot           TO r_guichetier;
GRANT EXECUTE ON guichet.sp_retrait         TO r_guichetier;
GRANT SELECT  ON credit.v_mes_dossiers      TO r_agent_credit;
GRANT SELECT  ON credit.v_tous_dossiers     TO r_directeur;
GRANT SELECT  ON compta.v_operations        TO r_comptable;
-- r_directeur herite de r_guichetier et r_agent_credit : pas de GRANT en double
-- Aucun WITH GRANT OPTION : pas de transfert de droits imprevu (limite du DAC)
GO

-- 6) Verification : permissions effectives d'un agent de credit
EXECUTE AS USER = 'u_agent1';
SELECT USER_NAME() AS identite;
SELECT * FROM fn_my_permissions('credit.v_mes_dossiers', 'OBJECT');
SELECT COUNT(*) AS mes_dossiers FROM credit.v_mes_dossiers;      -- attendu : 8
REVERT;
GO
