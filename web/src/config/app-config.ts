import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Sigma Orbis Strike",
  version: packageJson.version,
  copyright: `© ${currentYear}, Sigma Orbis. Based on ARTEX (AGPL-3.0).`,
  meta: {
    title: t("Sigma Orbis Strike — Autonomous Penetration Testing Console"),
    description: t("Console for the LLM-driven autonomous penetration testing system"),
  },
};
