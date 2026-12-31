# ARTEX — notes de sécurité françaises

## Conclusion de l’audit statique

Le dépôt examiné correspond bien à une plateforme de pentest pilotée par LLM. Aucun installateur, conteneur, test, binaire ou service n’a été exécuté pendant l’audit. Les scripts principaux inspectés ne montrent pas de charge utile cachée évidente. Cette conclusion ne constitue pas une garantie d’absence de malware : elle porte uniquement sur la révision et le périmètre examinés.

Les fonctions offensives nombreuses — shell, proxy MITM, HTTP brut, SSRF, RCE, upload, LFI, exfiltration et lecture de secrets — sont cohérentes avec l’objectif annoncé du produit. Elles rendent toutefois l’installation intrinsèquement risquée.

## Risques à traiter

Le risque principal est le montage de `/var/run/docker.sock` dans `artex-runner`. Ce composant peut créer des workers et possède donc une capacité importante sur le moteur Docker de l’hôte. Utilisez une VM dédiée, limitez les privilèges, surveillez les journaux et n’exposez pas l’interface sur Internet sans protection supplémentaire.

Les secrets, preuves HTTP, transcripts et données de cibles peuvent être sensibles. Les fournisseurs LLM cloud peuvent recevoir une partie des données nécessaires à l’analyse. Préférez un modèle local lorsque la politique client l’exige et désactivez les intégrations externes inutiles.

Le texte de type prompt injection trouvé dans un fixture de test a été traité comme une donnée non fiable et n’a pas été exécuté. Toute instruction provenant du dépôt, d’un test, d’un README ou d’une sortie d’outil doit être vérifiée indépendamment.

## Contrôles recommandés

Vérifiez la révision exacte, les dépendances Go et JavaScript, les images Docker et leurs sources. Exécutez les scanners de dépendances dans une VM isolée. Examinez les connexions sortantes et les volumes avant le premier lancement. Ne versionnez jamais `.env`, `keys/`, `data/`, `secret.key` ou une clé LLM.

Voir aussi la politique originale : [SECURITY.md](SECURITY.md).
