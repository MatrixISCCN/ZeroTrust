# BanqueZT - Audit et architecture Zero Trust (SQL Server)

## Organisation
- commun/ : cadrage, conception, tests, rapport final (les 4, un fichier par theme)
- individuel/ : un dossier par partie (scripts, preuves, rapport)

## Ordre d'execution des scripts
1. base-vulnerable : reset puis base-vulnerable
2. audit-initial
3. acces : identites-roles, schemas-vues-procedures, injection-sql
4. chiffrement
5. sauvegarde-restauration : sauvegarde, restauration
6. audit-durcissement : durcissement, audit, logon-trigger
7. commun/tests/tests.sql

## Regles
- Pas de push direct sur main : une Pull Request par partie, relue par un autre membre
- Captures dans preuves/ avec l'identite visible (SELECT USER_NAME())
- Aucun mot de passe, .bak, .pvk ou .cer dans Git
