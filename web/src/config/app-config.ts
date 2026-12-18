import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "Console",
  version: packageJson.version,
  copyright: `© ${currentYear}, Console.`,
  meta: {
    title: t("Web Console"),
    description: t("Console for the LLM-driven autonomous agent platform"),
  },
};
