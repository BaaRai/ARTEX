import packageJson from "../../package.json";

import { t } from "@/i18n";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Sigma Orbis Strike",
  version: packageJson.version,
  copyright: `© ${currentYear}, Sigma Orbis.`,
  meta: {
    title: t("Sigma Orbis Strike — Autonomous Penetration Testing Console"),
    description: t("Console for the LLM-driven autonomous penetration testing system"),
  },
};
