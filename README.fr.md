# ARTEX — documentation française

ARTEX est une plateforme auto-hébergée de tests d’intrusion pilotée par un modèle de langage. Un **planner** décompose un objectif, des **workers** exécutent des outils réels et les résultats sont reliés aux actifs découverts ainsi qu’aux requêtes/réponses HTTP qui servent de preuves.

> **Avertissement important :** ARTEX est un outil offensif. Ne l’utilisez que sur des systèmes dont vous possédez l’autorisation écrite. Installez-le de préférence dans une VM ou une machine dédiée, jamais directement sur un poste contenant des données sensibles.

## Vérifier qu’il s’agit du bon projet

Le dépôt officiel examiné est [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX). Il s’agit d’une continuation communautaire d’ARTEX sous licence **AGPL-3.0**. L’architecture observée comprend un backend Go, une interface Next.js, PostgreSQL, plusieurs agents LLM et un runner Docker destiné à isoler les workers.

ARTEX n’est pas un simple chatbot ni un scanner passif : il peut découvrir des actifs, envoyer du trafic, lancer des tests de vulnérabilité et conserver des preuves. Les fonctions de SSRF, RCE, LFI, upload, exfiltration et lecture de secrets correspondent à des scénarios de pentest prévus par le produit ; elles constituent néanmoins une capacité à haut risque, et non une preuve automatique de malware.

## Prérequis et principe de fonctionnement

L’installation originale utilise Docker Compose. Le runner `artex-runner` peut monter `/var/run/docker.sock` afin de créer les workers isolés. Ce montage donne un accès très puissant au moteur Docker de l’hôte : il faut donc considérer l’environnement comme une machine dédiée et appliquer les recommandations de [SECURITY.fr.md](SECURITY.fr.md).

ARTEX a besoin d’un fournisseur LLM pour lancer l’exploration. La configuration se fait dans un fichier `.env` non versionné. Ne publiez jamais ce fichier ni vos clés.

### Exemple DeepSeek compatible OpenAI

```dotenv
ARTEX_LLM_PROVIDER=openai
ARTEX_LLM_MODEL=deepseek-flash
ARTEX_LLM_BASE_URL=https://api.deepseek.com/v1
OPENAI_API_KEY=votre_cle_locale_non_versionnee
```

La clé doit rester dans l’environnement local ou dans un gestionnaire de secrets. ARTEX ajoute le chemin `/chat/completions` à la base URL OpenAI-compatible. Les autres profils pris en charge incluent Anthropic, OpenAI, OpenAI Responses, Ollama et une passerelle Bedrock.

## Démarrage prudent

1. Lire [INSTALL.fr.md](INSTALL.fr.md), [SECURITY.fr.md](SECURITY.fr.md) et la documentation originale avant toute exécution.
2. Créer une VM dédiée, limiter ses accès réseau et sauvegarder uniquement des données de test.
3. Configurer un modèle local ou un fournisseur cloud après avoir évalué la confidentialité des prompts, requêtes et preuves envoyés.
4. Définir explicitement le périmètre autorisé et commencer par une cible de laboratoire.
5. Ne pas lancer `install.sh`, `update.sh`, Docker Compose ou le mode développement avant d’avoir relu les scripts et accepté les risques.

Documentation originale : [README.md](README.md) · [INSTALL.md](INSTALL.md) · [SECURITY.md](SECURITY.md)
