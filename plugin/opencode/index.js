import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(here, "..");
const defaultBin = path.join(pluginRoot, "bin", "artex-mcp");
const skillsDir = path.join(pluginRoot, "skills");

function expandHome(p) {
  if (!p) return p;
  if (p === "~") return os.homedir();
  if (p.startsWith("~/")) return path.join(os.homedir(), p.slice(2));
  return p;
}

function parseSkillFile(filePath, fallbackId) {
  const raw = fs.readFileSync(filePath, "utf8");
  let name = fallbackId;
  let description = "";
  let content = raw;
  const fm = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?([\s\S]*)$/);
  if (fm) {
    const header = fm[1];
    content = fm[2].trim();
    const nameMatch = header.match(/^name:\s*(.+)$/m);
    if (nameMatch) name = nameMatch[1].trim().replace(/^["']|["']$/g, "");
    const descMatch = header.match(/^description:\s*(.+)$/m);
    if (descMatch) description = descMatch[1].trim().replace(/^["']|["']$/g, "");
  }
  return { id: fallbackId, name, description, path: filePath, content };
}

function loadBundledSkills(dir) {
  if (!fs.existsSync(dir)) return [];
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  const skills = [];
  for (const ent of entries) {
    if (!ent.isDirectory() && !ent.isSymbolicLink()) continue;
    const skillMd = path.join(dir, ent.name, "SKILL.md");
    if (!fs.existsSync(skillMd)) continue;
    try {
      skills.push(parseSkillFile(skillMd, ent.name));
    } catch {
      // Skip unreadable skill files
    }
  }
  return skills;
}

export default {
  id: "artex",
  async setup(ctx) {
    const opts = (ctx && ctx.options && typeof ctx.options === "object") ? ctx.options : {};
    const binary = expandHome(opts.binary || process.env.ARTEX_MCP_BIN || defaultBin);
    const dataDir = expandHome(opts.dataDir || process.env.ARTEX_DATA_DIR || path.join(os.homedir(), ".artex"));
    const proxy = opts.proxy !== undefined ? String(opts.proxy) : (process.env.ARTEX_MCP_PROXY ?? "");
    const serverName = opts.serverName || "artex";

    const replay = opts.replay === true || opts.replay === "true" || process.env.ARTEX_MCP_ENABLE_REPLAY === "1";
    const command = [binary, "serve", "--data", dataDir, `--proxy=${proxy}`];
    if (replay) command.push("--enable-replay");

    ctx.mcp.transform((reg) => {
      if (typeof reg.get === "function" && reg.get(serverName)) return;
      if (typeof reg.set === "function") {
        reg.set(serverName, {
          type: "local",
          command,
          cwd: os.homedir()
        });
      }
    });

    const bundledSkills = loadBundledSkills(skillsDir);
    if (bundledSkills.length > 0 && ctx.skill && typeof ctx.skill.transform === "function") {
      ctx.skill.transform((reg) => {
        for (const sk of bundledSkills) {
          if (typeof reg.get === "function" && reg.get(sk.id)) continue;
          if (typeof reg.add === "function") {
            reg.add(sk);
          }
        }
      });
    }
  }
};
