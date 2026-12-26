# ARTEX — guide d’installation français

Ce guide résume la procédure du dépôt. Il ne remplace pas la lecture de `INSTALL.md`, `SECURITY.md` et de `docker-compose.yml`.

## Avant de commencer

ARTEX est un outil de pentest autonome. Utilisez une VM ou une machine dédiée, avec un compte sans privilèges inutiles, des sauvegardes et un périmètre autorisé par écrit. N’installez pas ARTEX sur votre poste de travail principal sans séparation forte.

Le runner peut accéder au socket Docker de l’hôte pour créer ses workers. Cette conception est sensible : une erreur de configuration ou une vulnérabilité dans un worker peut avoir un impact sur l’hôte. Vérifiez les politiques Docker, le réseau sortant, les volumes et les secrets avant tout démarrage.

## Préparer la configuration

Copiez `.env.example` vers `.env` et renseignez uniquement les variables nécessaires. Le fichier `.env` doit rester local et ne doit jamais être commité.

Pour DeepSeek au format OpenAI-compatible :

```dotenv
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_MODEL=deepseek-flash
ARTEX_LLM_BASE_URL=https://api.deepseek.com/v1
OPENAI_API_KEY=clé_conservée_hors_Git
```

Vous pouvez utiliser un autre modèle compatible en changeant `ARTEX_LLM_MODEL`. N’écrivez pas la clé directement dans un script, un Dockerfile, un fichier de documentation ou une capture d’écran.

## Contrôles à effectuer avant lancement

Relisez les scripts d’installation et de mise à jour. `install.sh` peut installer Docker automatiquement sur Linux avec un script récupéré par `curl`; cette étape n’est pas anodine et doit être faite seulement après vérification de la source et de la version. `update.sh` peut mettre à jour le dépôt et les images. Ces scripts n’ont pas été exécutés pendant l’audit.

Contrôlez les montages de volumes (`data`, `keys`, `skills`), les réseaux, le proxy d’egress, les options `no-new-privileges` et la suppression de capacités. Désactivez les notifications, webhooks, Telegram, e-mail, S3 et OpenTelemetry si vous n’en avez pas besoin.

## Premier lancement recommandé

Commencez dans une VM sans données client, avec une cible de laboratoire et un périmètre minimal. Observez les journaux et les connexions sortantes. Vérifiez que les workers ne peuvent atteindre que les ressources prévues. N’utilisez pas `dev.sh` pour une cible réelle : ce mode peut réduire l’isolation.

Pour les commandes exactes et les options supportées, consultez le guide original. Cette traduction ne lance aucune commande à votre place.
