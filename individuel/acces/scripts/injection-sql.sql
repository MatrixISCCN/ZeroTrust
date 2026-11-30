/* ============================================================
   injection-sql.sql (P2, etape 5a)
   Demonstration avant / apres, puis remplacement des
   procedures vulnerables. A lancer en sysadmin, apres
   schemas-vues-procedures.sql.
   ============================================================ */
USE BanqueZT;
GO

-- AVANT : procedures vulnerables (concatenation)
-- 1) connexion applicative sans connaitre le mot de passe : '--' commente la suite
EXEC dbo.sp_login_app 'admin''--', 'nimporte';
-- 2) recherche detournee : OR 1=1 renvoie tous les clients, CIN compris
EXEC dbo.sp_recherche_client 'x'' OR 1=1 --';
GO

-- APRES : meme besoin, requetes parametrees (l'entree reste une donnee)
DECLARE @entree VARCHAR(100) = 'admin''--';
EXEC sp_executesql
  N'SELECT id_user, login, role_app FROM dbo.Utilisateur_App WHERE login = @l AND mot_de_passe = @p',
  N'@l VARCHAR(50), @p VARCHAR(50)', @l = @entree, @p = 'nimporte';            -- 0 ligne
GO

-- Remplacement : on supprime les procedures vulnerables...
DROP PROCEDURE dbo.sp_login_app;
DROP PROCEDURE dbo.sp_recherche_client;
GO
-- ... et on expose une version parametree, sans CIN, dans le schema guichet
CREATE PROCEDURE guichet.sp_recherche_client @nom VARCHAR(100) AS
BEGIN
  SET NOCOUNT ON;
  SELECT id_client, nom, prenom
  FROM dbo.Client
  WHERE nom = @nom;                              -- le parametre n'est jamais interprete comme du code
END;
GO
GRANT EXECUTE ON guichet.sp_recherche_client TO r_guichetier;
GO

-- Verification : l'entree malveillante est traitee comme un simple nom
EXEC guichet.sp_recherche_client 'x'' OR 1=1 --';                                -- 0 ligne
GO
