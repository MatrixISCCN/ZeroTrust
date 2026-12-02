/* ============================================================
   BanqueZT - base volontairement mal configuree (etat initial)
   Projet Zero Trust - Securite des bases de donnees
   Auteur : P1   Etape : 2
   A executer en sysadmin, sur une instance de TEST uniquement.
   Rejouable : le script nettoie ce qu'il a cree avant de recreer.
   Sous Linux : authentification SQL ou Kerberos/AD ; le port 1433
   est a restreindre avec ufw/nftables (voir aussi durcissement.sql).
   ============================================================ */
USE master;
GO
SET NOCOUNT ON;

IF SERVERPROPERTY('IsIntegratedSecurityOnly') = 1
  PRINT '/!\ Authentification integree uniquement : sous Linux, utiliser l''authentification SQL (comptes SQL) ou configurer Kerberos/AD, puis redemarrer le service (sudo systemctl restart mssql-server).';
GO

/* ---------- 0. Nettoyage (rend le script rejouable) ---------- */
IF EXISTS (SELECT 1 FROM sys.server_triggers WHERE name = 'trg_logon_contexte')
  DROP TRIGGER trg_logon_contexte ON ALL SERVER;
GO
IF DB_ID('BanqueZT') IS NOT NULL
BEGIN
  ALTER DATABASE BanqueZT SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
  DROP DATABASE BanqueZT;
END
GO
DECLARE @logins TABLE (n SYSNAME);
INSERT @logins VALUES ('u_guich1'),('u_agent1'),('u_dir1'),('u_compta1'),('u_audit1'),('app_banque'),('dba_secu'),('adm_projet');
DECLARE @n SYSNAME, @cmd NVARCHAR(MAX);
DECLARE c CURSOR LOCAL FOR SELECT n FROM @logins;
OPEN c; FETCH c INTO @n;
WHILE @@FETCH_STATUS = 0
BEGIN
  IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name = @n)
  BEGIN
    SET @cmd = 'DROP LOGIN ' + QUOTENAME(@n);
    EXEC (@cmd);
  END
  FETCH c INTO @n;
END
CLOSE c; DEALLOCATE c;
GO

/* ---------- 1. Creation de la base + FAILLES de configuration ---------- */
CREATE DATABASE BanqueZT;
GO
ALTER DATABASE BanqueZT SET RECOVERY SIMPLE;      -- FAILLE : pas de sauvegarde du journal, pas de point-in-time
ALTER DATABASE BanqueZT SET PAGE_VERIFY NONE;     -- FAILLE : corruption non detectee
ALTER DATABASE BanqueZT SET TRUSTWORTHY ON;       -- FAILLE : escalade de privileges possible
GO

/* ---------- 2. FAILLES au niveau du serveur : comptes ---------- */
-- sa actif avec un mot de passe trivial (retrouve par son SID, meme s'il a ete renomme)
DECLARE @sa SYSNAME = (SELECT name FROM sys.server_principals WHERE sid = 0x01);
DECLARE @cmd NVARCHAR(MAX);
SET @cmd = 'ALTER LOGIN ' + QUOTENAME(@sa) + ' ENABLE';
EXEC (@cmd);
SET @cmd = 'ALTER LOGIN ' + QUOTENAME(@sa) + ' WITH PASSWORD = ''123'', CHECK_POLICY = OFF';
EXEC (@cmd);
SET @cmd = 'ALTER AUTHORIZATION ON DATABASE::BanqueZT TO ' + QUOTENAME(@sa);  -- proprietaire = sa (+ TRUSTWORTHY)
EXEC (@cmd);
GO
-- Comptes metier : mot de passe faible, aucune politique
CREATE LOGIN u_guich1  WITH PASSWORD = '1234', CHECK_POLICY = OFF, DEFAULT_DATABASE = BanqueZT;
CREATE LOGIN u_agent1  WITH PASSWORD = '1234', CHECK_POLICY = OFF, DEFAULT_DATABASE = BanqueZT;
CREATE LOGIN u_dir1    WITH PASSWORD = '1234', CHECK_POLICY = OFF, DEFAULT_DATABASE = BanqueZT;
CREATE LOGIN u_compta1 WITH PASSWORD = '1234', CHECK_POLICY = OFF, DEFAULT_DATABASE = BanqueZT;
CREATE LOGIN u_audit1  WITH PASSWORD = '1234', CHECK_POLICY = OFF, DEFAULT_DATABASE = BanqueZT;
-- Compte applicatif surdimensionne : sysadmin + mot de passe trivial
CREATE LOGIN app_banque WITH PASSWORD = 'banque', CHECK_POLICY = OFF, DEFAULT_DATABASE = BanqueZT;
ALTER SERVER ROLE sysadmin ADD MEMBER app_banque;
GO

/* ---------- 3. FAILLES : surface d'attaque du serveur ---------- */
EXEC sp_configure 'show advanced options', 1;          RECONFIGURE;
EXEC sp_configure 'xp_cmdshell', 1;                    RECONFIGURE;  -- execution de commandes systeme
EXEC sp_configure 'Ole Automation Procedures', 1;      RECONFIGURE;
EXEC sp_configure 'clr enabled', 1;                    RECONFIGURE;
GO
/* Note Linux : sp_configure accepte ces valeurs (utile pour la demonstration
   et les tests T16), mais xp_cmdshell et Ole Automation Procedures ne sont
   pas supportes a l'execution sur SQL Server sous Linux. Les activer ici
   illustre donc la faille de configuration, sans commande systeme possible. */

USE BanqueZT;
GO

/* ---------- 4. Tables ---------- */
CREATE TABLE dbo.Agence (
  id_agence   INT IDENTITY(1,1) PRIMARY KEY,
  nom_agence  VARCHAR(60) NOT NULL,
  ville       VARCHAR(40) NOT NULL
);

CREATE TABLE dbo.Employe (
  id_employe  INT IDENTITY(1,1) PRIMARY KEY,
  nom         VARCHAR(50) NOT NULL,
  prenom      VARCHAR(50) NOT NULL,
  poste       VARCHAR(30) NOT NULL,
  salaire     DECIMAL(10,2) NOT NULL,            -- sensible
  id_agence   INT NOT NULL REFERENCES dbo.Agence(id_agence),
  login_sql   SYSNAME NULL
);

CREATE TABLE dbo.Client (
  id_client       INT IDENTITY(1,1) PRIMARY KEY,
  nom             VARCHAR(50) NOT NULL,
  prenom          VARCHAR(50) NOT NULL,
  cin             VARCHAR(12) NOT NULL,           -- sensible, en clair
  telephone       VARCHAR(15) NULL,               -- personnel, en clair
  email           VARCHAR(80) NULL,               -- personnel, en clair
  adresse         VARCHAR(120) NULL,
  date_naissance  DATE NULL,
  id_agence       INT NOT NULL REFERENCES dbo.Agence(id_agence)
);

CREATE TABLE dbo.Compte (
  num_compte      INT IDENTITY(1000,1) PRIMARY KEY,
  id_client       INT NOT NULL REFERENCES dbo.Client(id_client),
  id_agence       INT NOT NULL REFERENCES dbo.Agence(id_agence),
  iban            VARCHAR(34) NULL,
  solde           DECIMAL(15,2) NOT NULL CHECK (solde >= 0),
  type_compte     VARCHAR(15) NOT NULL,
  date_ouverture  DATE NOT NULL
);

CREATE TABLE dbo.Carte (
  id_carte    INT IDENTITY(1,1) PRIMARY KEY,
  num_compte  INT NOT NULL REFERENCES dbo.Compte(num_compte),
  num_carte   VARCHAR(19) NOT NULL,               -- FAILLE : numero de carte en clair
  cvv         VARCHAR(4)  NOT NULL,               -- FAILLE GRAVE : CVV stocke (interdit par PCI-DSS)
  date_exp    DATE NOT NULL
);

CREATE TABLE dbo.Operation (
  id_op       INT IDENTITY(1,1) PRIMARY KEY,
  num_compte  INT NOT NULL REFERENCES dbo.Compte(num_compte),
  type_op     VARCHAR(10) NOT NULL,
  montant     DECIMAL(15,2) NOT NULL CHECK (montant > 0),
  date_op     DATETIME NOT NULL DEFAULT GETDATE(),
  id_employe  INT NULL REFERENCES dbo.Employe(id_employe)
);

CREATE TABLE dbo.Pret (
  id_pret      INT IDENTITY(1,1) PRIMARY KEY,
  id_client    INT NOT NULL REFERENCES dbo.Client(id_client),
  montant      DECIMAL(15,2) NOT NULL,
  taux         DECIMAL(4,2) NOT NULL,
  duree_mois   INT NOT NULL,
  statut       VARCHAR(15) NOT NULL,
  agent_login  SYSNAME NULL                       -- sert a la vue "mes dossiers" (CURRENT_USER)
);

CREATE TABLE dbo.Utilisateur_App (
  id_user       INT IDENTITY(1,1) PRIMARY KEY,
  login         VARCHAR(50) NOT NULL,
  mot_de_passe  VARCHAR(50) NOT NULL,             -- FAILLE : mots de passe en clair
  role_app      VARCHAR(20) NOT NULL
);
GO

/* ---------- 5. Donnees de test ---------- */
INSERT dbo.Agence (nom_agence, ville) VALUES
('Agence Maarif','Casablanca'), ('Agence Agdal','Rabat'), ('Agence Gueliz','Marrakech'),
('Agence Centre','Tanger'), ('Agence Centre','El Jadida');

INSERT dbo.Employe (nom, prenom, poste, salaire, id_agence, login_sql) VALUES
('Idrissi','Karim','Guichetier',6000,1,'u_guich1'),
('Tazi','Salma','Directeur',25000,1,'u_dir1'),
('Chraibi','Youssef','Agent de credit',12000,1,'u_agent1'),
('Berrada','Nadia','Comptable',14000,2,'u_compta1'),
('Fassi','Omar','Auditeur interne',16000,2,'u_audit1'),
('Lahlou','Imane','Guichetier',6200,3,NULL),
('Mansouri','Hamza','Agent de credit',11800,3,NULL),
('Kabbaj','Rania','Guichetier',5900,4,NULL),
('Sebti','Anas','Agent de credit',12500,5,NULL),
('Ouazzani','Meryem','Administrateur BD',18000,1,NULL);

INSERT dbo.Client (nom, prenom, cin, telephone, email, adresse, date_naissance, id_agence) VALUES
('Alaoui','Sara','BK123456','0612345678','sara.alaoui@mail.ma','12 Rue Ibn Sina, Casablanca','1990-04-12',1),
('Bennani','Omar','BE654321','0698765432','omar.bennani@mail.ma','5 Av. Hassan II, Rabat','1985-11-03',2),
('Cherkaoui','Lina','BH238745','0661223344','lina.cherkaoui@mail.ma','27 Rue Moulay Youssef, Marrakech','1993-07-21',3),
('Daoudi','Yassine','BJ771209','0677889900','yassine.daoudi@mail.ma','8 Bd Mohammed V, Tanger','1979-02-17',4),
('El Amrani','Hajar','BL456123','0655443322','hajar.elamrani@mail.ma','3 Rue Fes, El Jadida','1996-09-30',5),
('Fassi Fihri','Mehdi','BK908172','0611002233','mehdi.fassifihri@mail.ma','41 Bd Zerktouni, Casablanca','1982-12-05',1),
('Ghazali','Salma','BE334455','0644556677','salma.ghazali@mail.ma','16 Av. Allal Ben Abdellah, Rabat','1991-05-14',2),
('Haddad','Anouar','BH667788','0633221100','anouar.haddad@mail.ma','22 Rue Liberte, Marrakech','1988-08-08',3),
('Idrissi','Kenza','BJ112233','0699887766','kenza.idrissi@mail.ma','9 Rue Tetouan, Tanger','1994-01-26',4),
('Jabri','Reda','BL998877','0622334455','reda.jabri@mail.ma','14 Bd Docteur Fleming, El Jadida','1976-10-19',5),
('Kettani','Ines','BK554433','0688776655','ines.kettani@mail.ma','31 Rue Oqba, Casablanca','1999-03-02',1),
('Lamrani','Soufiane','BE221100','0666554433','soufiane.lamrani@mail.ma','7 Rue Oudaya, Rabat','1984-06-23',2),
('Mernissi','Aya','BH889900','0655667788','aya.mernissi@mail.ma','19 Av. Mohammed VI, Marrakech','1997-11-11',3),
('Naciri','Walid','BJ443322','0611223399','walid.naciri@mail.ma','2 Rue Ibn Battouta, Tanger','1981-04-04',4),
('Ouahbi','Zineb','BL667700','0677001122','zineb.ouahbi@mail.ma','25 Rue Kasbah, El Jadida','1992-02-28',5),
('Rhazi','Ayoub','BK009988','0633445566','ayoub.rhazi@mail.ma','50 Rue Racine, Casablanca','1987-09-09',1),
('Sbai','Nawal','BE778899','0644112200','nawal.sbai@mail.ma','11 Av. des FAR, Rabat','1995-12-15',2),
('Tahiri','Badr','BH556611','0688990011','badr.tahiri@mail.ma','4 Rue Yacoub El Mansour, Marrakech','1983-07-07',3),
('Zniber','Chaimae','BJ990011','0622119988','chaimae.zniber@mail.ma','36 Bd Pasteur, Tanger','1998-05-20',4),
('Zouine','Amine','BL112299','0655009911','amine.zouine@mail.ma','6 Rue Hassan I, El Jadida','1980-08-31',5);

-- 1 compte courant par client + 1 compte epargne pour les 10 premiers
INSERT dbo.Compte (id_client, id_agence, iban, solde, type_compte, date_ouverture)
SELECT id_client, id_agence, '', ((id_client * 7351) % 150000) + 1000.00, 'COURANT',
       DATEADD(DAY, -(id_client * 37), CAST(GETDATE() AS DATE))
FROM dbo.Client;

INSERT dbo.Compte (id_client, id_agence, iban, solde, type_compte, date_ouverture)
SELECT id_client, id_agence, '', ((id_client * 12347) % 300000) + 5000.00, 'EPARGNE',
       DATEADD(DAY, -(id_client * 21), CAST(GETDATE() AS DATE))
FROM dbo.Client WHERE id_client <= 10;

UPDATE dbo.Compte
SET iban = 'MA64011519' + RIGHT(REPLICATE('0', 18) + CAST(num_compte AS VARCHAR(18)), 18);

-- Cartes (numeros FICTIFS de test) : 1 par compte courant
INSERT dbo.Carte (num_compte, num_carte, cvv, date_exp)
SELECT num_compte,
       '4539' + RIGHT('000000000000' + CAST((CAST(num_compte AS BIGINT) * 73856093) % 1000000000000 AS VARCHAR(12)), 12),
       RIGHT('000' + CAST((num_compte * 37) % 1000 AS VARCHAR(3)), 3),
       DATEADD(YEAR, 2 + (num_compte % 3), '2026-06-30')
FROM dbo.Compte WHERE type_compte = 'COURANT';

-- 300 operations historiques
;WITH c AS (
  SELECT num_compte, ROW_NUMBER() OVER (ORDER BY num_compte) AS rn FROM dbo.Compte
),
n AS (
  SELECT TOP (300) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS i
  FROM sys.all_objects a CROSS JOIN sys.all_objects b
)
INSERT dbo.Operation (num_compte, type_op, montant, date_op, id_employe)
SELECT c.num_compte,
       CASE n.i % 3 WHEN 0 THEN 'RETRAIT' WHEN 1 THEN 'DEPOT' ELSE 'VIREMENT' END,
       ((n.i * 137) % 5000) + 50.00,
       DATEADD(DAY, -(n.i % 180), GETDATE()),
       (n.i % 10) + 1
FROM n JOIN c ON c.rn = (n.i % (SELECT COUNT(*) FROM dbo.Compte)) + 1;

-- 12 prets : 8 pour u_agent1, 4 pour u_dir1
INSERT dbo.Pret (id_client, montant, taux, duree_mois, statut, agent_login)
SELECT id_client,
       20000 + (id_client * 13000.00),
       3.50 + (id_client % 5) * 0.50,
       12 * (1 + id_client % 5),
       CASE id_client % 4 WHEN 0 THEN 'REMBOURSE' WHEN 1 THEN 'EN_COURS' WHEN 2 THEN 'ACCORDE' ELSE 'REFUSE' END,
       CASE WHEN id_client % 3 = 0 THEN 'u_dir1' ELSE 'u_agent1' END
FROM dbo.Client WHERE id_client <= 12;

INSERT dbo.Utilisateur_App (login, mot_de_passe, role_app) VALUES
('admin','admin123','ADMIN'), ('guichet1','guichet2026','GUICHET'),
('credit1','credit!','CREDIT'), ('compta1','Compta@2026','COMPTA');
GO

/* ---------- 6. FAILLE : procedures vulnerables a l'injection SQL ---------- */
CREATE PROCEDURE dbo.sp_recherche_client @nom VARCHAR(100) AS
BEGIN
  DECLARE @sql NVARCHAR(MAX) =
    N'SELECT id_client, nom, prenom, cin, telephone FROM dbo.Client WHERE nom = ''' + @nom + N'''';
  EXEC (@sql);                                   -- concatenation : injectable
END;
GO
CREATE PROCEDURE dbo.sp_login_app @login VARCHAR(50), @pwd VARCHAR(50) AS
BEGIN
  DECLARE @sql NVARCHAR(MAX) =
    N'SELECT id_user, login, role_app FROM dbo.Utilisateur_App WHERE login = ''' + @login +
    N''' AND mot_de_passe = ''' + @pwd + N'''';
  EXEC (@sql);                                   -- concatenation : injectable
END;
GO

/* ---------- 7. FAILLES : utilisateurs de la base ---------- */
DECLARE @u SYSNAME, @cmd NVARCHAR(MAX);
DECLARE cu CURSOR LOCAL FOR
  SELECT n FROM (VALUES ('u_guich1'),('u_agent1'),('u_dir1'),('u_compta1'),('u_audit1')) v(n);
OPEN cu; FETCH cu INTO @u;
WHILE @@FETCH_STATUS = 0
BEGIN
  SET @cmd = 'CREATE USER ' + QUOTENAME(@u) + ' FOR LOGIN ' + QUOTENAME(@u);
  EXEC (@cmd);
  SET @cmd = 'ALTER ROLE db_owner ADD MEMBER ' + QUOTENAME(@u);   -- FAILLE : tout le monde proprietaire
  EXEC (@cmd);
  FETCH cu INTO @u;
END
CLOSE cu; DEALLOCATE cu;

GRANT CONNECT TO guest;                          -- FAILLE : compte invite actif
GRANT SELECT ON dbo.Client TO guest;             -- FAILLE : lecture anonyme des clients
GO

/* ---------- 8. Verification rapide ---------- */
SELECT 'Agence' AS tbl, COUNT(*) AS nb FROM dbo.Agence
UNION ALL SELECT 'Employe', COUNT(*) FROM dbo.Employe
UNION ALL SELECT 'Client', COUNT(*) FROM dbo.Client
UNION ALL SELECT 'Compte', COUNT(*) FROM dbo.Compte
UNION ALL SELECT 'Carte', COUNT(*) FROM dbo.Carte
UNION ALL SELECT 'Operation', COUNT(*) FROM dbo.Operation
UNION ALL SELECT 'Pret', COUNT(*) FROM dbo.Pret
UNION ALL SELECT 'Utilisateur_App', COUNT(*) FROM dbo.Utilisateur_App;
-- Attendu : 5 / 10 / 20 / 30 / 20 / 300 / 12 / 4
GO
