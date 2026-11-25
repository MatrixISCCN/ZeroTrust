# ---------- Dossiers ----------
$dirs = @(
 "commun/cadrage/preuves","commun/conception/preuves","commun/tests/preuves","commun/rapport-final",
 "individuel/base-vulnerable/scripts","individuel/base-vulnerable/preuves",
 "individuel/audit-initial/scripts","individuel/audit-initial/preuves",
 "individuel/acces/scripts","individuel/acces/preuves",
 "individuel/chiffrement/scripts","individuel/chiffrement/preuves",
 "individuel/sauvegarde-restauration/scripts","individuel/sauvegarde-restauration/preuves",
 "individuel/audit-durcissement/scripts","individuel/audit-durcissement/preuves")
foreach ($d in $dirs) {
  New-Item -ItemType Directory -Force -Path $d | Out-Null
  New-Item -ItemType File -Force -Path "$d/.gitkeep" | Out-Null
}

# ---------- Scripts SQL (vides) ----------
$sql = @(
 "individuel/base-vulnerable/scripts/base-vulnerable.sql",
 "individuel/base-vulnerable/scripts/reset.sql",
 "individuel/audit-initial/scripts/audit-initial.sql",
 "individuel/acces/scripts/identites-roles.sql",
 "individuel/acces/scripts/schemas-vues-procedures.sql",
 "individuel/acces/scripts/injection-sql.sql",
 "individuel/chiffrement/scripts/chiffrement.sql",
 "individuel/sauvegarde-restauration/scripts/sauvegarde.sql",
 "individuel/sauvegarde-restauration/scripts/restauration.sql",
 "individuel/audit-durcissement/scripts/durcissement.sql",
 "individuel/audit-durcissement/scripts/audit.sql",
 "individuel/audit-durcissement/scripts/logon-trigger.sql",
 "commun/tests/tests.sql")
foreach ($f in $sql) { New-Item -ItemType File -Force -Path $f | Out-Null }

# ---------- Rapports individuels ----------
foreach ($d in "base-vulnerable","audit-initial","acces","chiffrement","sauvegarde-restauration","audit-durcissement") {
  $txt = "# $d`n`n## Objectif`n`n## Scripts utilises`n`n## Resultat attendu`n`n## Preuves`n`n## Conclusion`n"
  Set-Content -Path "individuel/$d/rapport.md" -Value $txt
}

# ---------- Partie commune : un fichier par theme ----------
foreach ($e in "cadrage","conception","tests") {
  foreach ($t in "base","acces","donnees","surveillance") { Set-Content "commun/$e/$t.md" "# $e - $t" }
  Set-Content "commun/$e/rapport.md" "# $e (fusion des 4 themes)"
}
foreach ($t in "base","acces","donnees","surveillance") { Set-Content "commun/rapport-final/$t.md" "# Rapport final - $t" }
Set-Content "commun/rapport-final/rapport-final.md" "# Rapport final"

# ---------- .gitignore ----------
@'
*.bak
*.trn
*.mdf
*.ldf
*.ndf
*.sqlaudit
*.pvk
*.cer
*.pfx
secrets.env
.vs/
'@ | Set-Content .gitignore

# ---------- README ----------
@'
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
'@ | Set-Content README.md

Write-Host "Arborescence creee."