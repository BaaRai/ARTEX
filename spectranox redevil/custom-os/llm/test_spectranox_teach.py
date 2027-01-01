"""Tests for the student tool/lab teacher (spectranox_teach) and its wiring into the tool engine.

Run from llm/:  python3 -m unittest test_spectranox_teach
These tests never run a tool or a container: they check the lessons, the routing, and the
non-executing branches of the lab installer only.
"""
import re
import unittest

import spectranox_teach as teach
import spectranox_kali_tools as kt


class TargetExtraction(unittest.TestCase):
    def test_default_target_is_skillsuprise(self):
        self.assertEqual(teach.extract_target("how do i scan with nmap"), "skillsuprise.com")

    def test_named_domain_wins(self):
        self.assertEqual(teach.extract_target("nmap scan of example.com please"), "example.com")

    def test_url_is_reduced_to_host(self):
        self.assertEqual(teach.extract_target("scan https://test.example.org/path"), "test.example.org")

    def test_ip_target(self):
        self.assertEqual(teach.extract_target("explain nmap on 10.0.0.5"), "10.0.0.5")

    def test_a_filename_is_not_a_target(self):
        self.assertEqual(teach.extract_target("explain how to read config.py"), "skillsuprise.com")


class ToolResolution(unittest.TestCase):
    def test_named_tools(self):
        for q, tool in [("explain nmap", "nmap"), ("teach me gobuster", "gobuster"),
                        ("what are the options for sqlmap", "sqlmap"), ("how to use wireshark", "wireshark")]:
            self.assertEqual(teach.resolve_tool(q), tool, q)

    def test_concepts_map_to_a_tool(self):
        self.assertEqual(teach.resolve_tool("how do i find hidden directories on a site"), "gobuster")
        self.assertEqual(teach.resolve_tool("how do i test for sql injection"), "sqlmap")
        self.assertEqual(teach.resolve_tool("how do i find subdomains"), "subfinder")

    def test_every_concept_maps_to_a_real_lesson(self):
        # No concept phrase may point at a tool with no lesson (case-insensitive).
        keys = {k.lower() for k in teach.TEACH}
        for phrase, tool in teach.CONCEPT_TO_TOOL.items():
            self.assertIn(tool.lower(), keys, f"{phrase} -> {tool}")

    def test_new_concepts_resolve(self):
        for q, tool in [("how do i find xss", "dalfox"), ("what is a reverse shell", "nc"),
                        ("how do i decode a jwt", "jwt_tool"), ("how do i recover deleted files", "foremost"),
                        ("how do i scan a web server", "nikto")]:
            self.assertEqual(teach.resolve_tool(q), tool, q)


class TeachGating(unittest.TestCase):
    def test_teaching_questions_are_claimed(self):
        for q in ["explain nmap", "how do i do an nmap scan to skillsuprise.com",
                  "teach me gobuster", "nmap cheat sheet", "what are the options for sqlmap",
                  "how do i install dvwa in docker", "how to set up juice shop"]:
            self.assertIsNotNone(teach.looks_like_teach(q), q)

    def test_plain_instructions_are_not_claimed(self):
        for q in ["scan skillsuprise.com and run it", "set dark mode", "open firefox",
                  "nmap skillsuprise.com", "install dvwa", "set up juice shop"]:
            self.assertIsNone(teach.looks_like_teach(q), q)

    def test_install_detection(self):
        self.assertEqual(teach.looks_like_install("install dvwa")[0], "dvwa")
        self.assertEqual(teach.looks_like_install("set up juice shop on kali"), ("juice-shop", "Kali"))
        self.assertEqual(teach.looks_like_install("set up a sql database")[0], "mysql")

    def test_a_teaching_question_is_not_an_install(self):
        # "how do i install dvwa" is a request to be shown the guide, not to run the install.
        self.assertIsNone(teach.looks_like_install("how do i install dvwa in docker"))
        self.assertIsNotNone(teach.looks_like_teach("how do i install dvwa in docker"))


class ToolLessonContent(unittest.TestCase):
    def test_nmap_lesson_is_a_full_ladder_on_the_target(self):
        out = teach.teach("how do i do an nmap scan to skillsuprise.com")
        self.assertIn("nmap", out)
        self.assertIn("skillsuprise.com", out)
        # Many example commands, each with the tool and an explanation arrow.
        self.assertGreaterEqual(out.count("$ "), 8)
        self.assertIn("-sV", out)
        self.assertIn("Safety:", out)
        self.assertNotIn("{target}", out)        # the placeholder must be filled in

    def test_target_substitution(self):
        out = teach.teach("explain nmap on example.com")
        self.assertIn("nmap example.com", out)
        self.assertNotIn("skillsuprise.com", out)

    def test_every_authored_tool_renders_cleanly(self):
        for tool in teach.TEACH:
            out = teach.render(tool, "example.com")
            self.assertNotIn("{target}", out, tool)
            self.assertIn(tool, out, tool)
            self.assertTrue(out.strip(), tool)

    def test_authored_examples_are_well_formed(self):
        for tool, entry in teach.TEACH.items():
            for label, cmd, explain in entry.get("examples", []):
                self.assertTrue(label.strip(), tool)
                self.assertTrue(cmd.strip(), tool)
                self.assertTrue(explain.strip(), tool)

    def test_lessons_are_beginner_friendly(self):
        out = teach.render("nmap")
        self.assertIn("New to this?", out)
        self.assertIn("(start here)", out)                 # the first command is marked
        self.assertIn("Words that may be new:", out)
        self.assertIn("port =", out)                       # jargon it uses is defined in plain words

    def test_glossary_only_defines_words_the_lesson_uses(self):
        # nmap never talks about cross-site scripting, so its lesson must not define XSS.
        out = teach.render("nmap")
        self.assertNotIn("XSS (cross-site scripting) =", out)
        # sqlmap does, so its lesson should define it.
        self.assertIn("SQL injection =", teach.render("sqlmap"))

    def test_offensive_tools_carry_authorization_warnings(self):
        for tool in ("sqlmap", "hydra", "john", "hashcat"):
            out = teach.render(tool).lower()
            self.assertTrue("permission" in out or "authorized" in out or "own" in out, tool)

    def test_generic_fallback_has_no_invented_options(self):
        # A catalog tool with no hand-written lesson: it must point at the tool's own --help and
        # list no fabricated options.
        authored = set(teach.TEACH)
        cat = teach._load_catalog()
        generic = next((n for n in cat if n.lower() not in authored
                        and cat[n].get("mode") != "python"), None)
        self.assertIsNotNone(generic)
        entry = teach._generic_entry(generic, cat)
        self.assertTrue(entry.get("generic"))
        self.assertEqual(entry.get("options"), [])
        self.assertIn("--help", entry.get("help_hint", ""))


class LabSetupContent(unittest.TestCase):
    def test_every_lab_renders_with_docker_and_safety(self):
        for lab in teach.LABS:
            out = teach.render_lab(lab)
            self.assertIn("Spectranox", out, lab)
            self.assertIn("Safety:", out, lab)
            self.assertTrue(out.strip(), lab)

    def test_labs_have_a_docker_beginner_note_and_start_here(self):
        for lab in ("dvwa", "juice-shop"):
            out = teach.render_lab(lab)
            self.assertIn("New to Docker?", out, lab)
            self.assertIn("(start here)", out, lab)

    def test_vulnerable_apps_bind_to_localhost(self):
        # The deliberately-vulnerable web labs must be shown bound to 127.0.0.1, never the internet.
        for lab in ("dvwa", "juice-shop", "mutillidae", "webgoat"):
            out = teach.render_lab(lab)
            self.assertIn("127.0.0.1", out, lab)

    def test_docker_install_builds_a_named_container(self):
        for lab in ("dvwa", "juice-shop", "mutillidae", "webgoat", "mysql"):
            info = teach.docker_install(lab)
            self.assertIsNotNone(info, lab)
            self.assertTrue(info["container"])
            self.assertTrue(info["cmd"].startswith("docker run"), lab)

    def test_custom_project_has_no_single_install_command(self):
        self.assertIsNone(teach.docker_install("custom-project"))

    def test_lab_set_has_grown(self):
        # Guard so the lab set (web, api, graphql, sqli, node, db, cve, mobile, custom) does not shrink.
        self.assertGreaterEqual(len(teach.LABS), 14)
        for lab in ("vampi", "bwapp", "dvga", "sqli-labs", "dvna", "vulhub", "mobile-target", "crapi"):
            self.assertIn(lab, teach.LABS)

    def test_crapi_is_guide_only_and_warns_it_is_heavy(self):
        # crAPI is multi-container: guide-only, and must warn it is unsuited to a low-RAM box.
        self.assertIsNone(teach.docker_install("crapi"))
        out = teach.render_lab("crapi")
        self.assertIn("docker compose", out)
        self.assertTrue("GB" in out or "HEAVY" in out.upper(), "crAPI must warn about its resource needs")

    def test_mobile_target_is_guide_only_and_linked_from_mobile_playbook(self):
        self.assertIn("mobile-target", teach.LABS)
        self.assertIsNone(teach.docker_install("mobile-target"))   # an APK to analyse, not a server
        self.assertIn("mobile-target", teach.PLAYBOOKS["mobile"]["see_also_labs"])

    def test_every_playbook_lab_reference_is_real(self):
        for name, pb in teach.PLAYBOOKS.items():
            for lab in pb.get("see_also_labs", []):
                self.assertIn(lab, teach.LABS, f"{name} -> {lab}")

    def test_sqli_labs_teaches_union_injection(self):
        info = teach.docker_install("sqli-labs")
        self.assertIn("acgpiano/sqli-labs", info["cmd"])
        out = teach.render_lab("sqli-labs")
        self.assertIn("union select", out.lower())
        self.assertIn("Less-1", out)

    def test_vulhub_is_guide_only_not_auto_run(self):
        # Vulhub needs the student to pick a CVE folder, so it must NOT produce a single auto-run command.
        self.assertIn("vulhub", teach.LABS)
        self.assertIsNone(teach.docker_install("vulhub"))
        out = teach.render_lab("vulhub")
        self.assertIn("docker compose up", out)
        self.assertIn("README.md", out)

    def test_dvga_graphql_lab_installs_and_teaches_introspection(self):
        info = teach.docker_install("dvga")
        self.assertIsNotNone(info)
        self.assertIn("dolevf/dvga", info["cmd"])
        out = teach.render_lab("dvga")
        self.assertIn("__schema", out)   # the universal GraphQL introspection query

    def test_vampi_api_lab_exists_and_installs(self):
        self.assertIn("vampi", teach.LABS)
        self.assertEqual(teach.resolve_lab("set up a vulnerable api"), "vampi")
        info = teach.docker_install("vampi")
        self.assertIsNotNone(info)
        self.assertIn("erev0s/vampi", info["cmd"])
        self.assertIn("127.0.0.1:5000:5000", info["cmd"])
        # the API playbook points at it, and it is a real lab
        self.assertIn("vampi", teach.PLAYBOOKS["api"]["see_also_labs"])

    def test_mysql_guide_covers_kali_mariadb(self):
        out = teach.render_lab("mysql")
        self.assertIn("mariadb", out.lower())
        self.assertIn("sudo mysql", out)

    def test_mysql_lab_teaches_sql_queries_hands_on(self):
        out = teach.render_lab("mysql")
        for kw in ("CREATE DATABASE", "INSERT INTO", "SELECT", "JOIN", "ORDER BY"):
            self.assertIn(kw, out, kw)
        # and ties the query level back to why SQL injection works
        self.assertIn("OR '1'='1", out)

    def test_dvwa_has_file_upload_and_csrf_exercises(self):
        out = teach.render_lab("dvwa")
        self.assertIn("File Upload", out)
        self.assertIn("CSRF", out)
        self.assertGreaterEqual(out.count("Exercise: "), 6)

    def test_vuln_apps_have_a_usage_walkthrough(self):
        # DVWA/Juice Shop/Mutillidae/WebGoat must teach how to USE them, step by step, not just install.
        for lab in ("dvwa", "juice-shop", "mutillidae", "webgoat"):
            out = teach.render_lab(lab)
            self.assertIn("your first exercise", out.lower(), lab)
            self.assertIn("Do:", out, lab)
            self.assertIn("You see:", out, lab)

    def test_walkthroughs_show_the_real_payload(self):
        # The canonical first SQL-injection payloads must actually appear, so a student can follow along.
        self.assertIn("OR '1'='1", teach.render_lab("dvwa"))
        self.assertIn("OR 1=1", teach.render_lab("juice-shop"))

    def test_dvwa_has_full_walkthroughs_for_several_vulns(self):
        out = teach.render_lab("dvwa")
        for name in ("Reflected XSS", "Stored XSS", "Command Injection", "File Inclusion"):
            self.assertIn("Exercise: " + name, out, name)
        # each exercise is full Do/You see steps, not just a pointer
        self.assertGreaterEqual(out.count("Exercise: "), 4)
        self.assertIn("/etc/passwd", out)   # the real LFI payload is shown

    def test_core_labs_offer_more_exercises(self):
        # The three named vuln apps should point beyond the first exercise (XSS, command injection, etc.).
        for lab in ("dvwa", "juice-shop", "mutillidae"):
            out = teach.render_lab(lab)
            self.assertIn("More exercises to try on your own:", out, lab)
            self.assertIn("XSS", out, lab)

    def test_named_vuln_apps_have_full_extra_exercises(self):
        # Each named app carries full Do/You see exercises beyond its first walkthrough, not just pointers.
        for lab in ("dvwa", "juice-shop", "mutillidae"):
            out = teach.render_lab(lab)
            self.assertGreaterEqual(out.count("Exercise: "), 2, lab)

    def test_lab_see_also_does_not_call_a_tool_a_lab(self):
        # DVWA cross-references tools (sqlmap/john); the renderer must not list them under "Related labs".
        out = teach.render_lab("dvwa")
        if "Related labs you can also set up:" in out:
            labs_line = [l for l in out.splitlines() if l.startswith("Related labs you can also set up:")][0]
            self.assertNotIn("sqlmap", labs_line)


class WiderToolCoverage(unittest.TestCase):
    def test_spectranox_own_commands_are_taught_with_real_syntax(self):
        # The three Spectranox-own bug-bounty commands must be explained with their real invocation.
        self.assertIn("crtsh ", teach.render("crtsh", "example.com"))
        self.assertIn("dorks ", teach.render("dorks", "example.com"))
        self.assertIn("wappalyzer ", teach.render("wappalyzer", "example.com"))

    def test_new_kali_tools_resolve_and_render(self):
        for q, tool in [("explain metasploit", "metasploit"), ("how do i use dalfox", "dalfox"),
                        ("teach me aircrack", "aircrack-ng"), ("what is steghide", "steghide"),
                        ("crawl a site with katana", "katana"), ("find secrets with gitleaks", "gitleaks"),
                        ("reverse engineering with radare2", "radare2")]:
            self.assertEqual(teach.resolve_tool(q), tool, q)
            out = teach.render(tool, "example.com")
            self.assertNotIn("{target}", out, tool)

    def test_offensive_additions_carry_authorization_warnings(self):
        for tool in ("metasploit", "commix", "dalfox", "xsstrike", "wifite", "aircrack-ng"):
            out = teach.render(tool).lower()
            self.assertTrue("permission" in out or "authorized" in out or "own" in out, tool)

    def test_coverage_has_grown(self):
        # A guard so the curriculum does not silently shrink.
        self.assertGreaterEqual(len(teach.TEACH), 95)

    def test_every_lesson_says_how_to_get_the_tool(self):
        for tool in teach.TEACH:
            out = teach.render(tool, "example.com")
            self.assertIn("Getting it:", out, tool)

    def test_spectranox_own_install_says_built_in(self):
        for tool in ("crtsh", "dorks", "wappalyzer"):
            out = teach.render(tool, "example.com")
            self.assertIn("built in", out.lower(), tool)


class Playbooks(unittest.TestCase):
    def test_methodology_questions_route_to_a_playbook(self):
        cases = [
            ("how do i test a website", "web-app"),
            ("where do i start on a box", "host-network"),
            ("how do i do recon on a domain", "recon"),
            ("how do i crack a password", "passwords"),
            ("how do i test my wifi", "wifi"),
            ("how do i solve a ctf", "ctf"),
            ("how do i test an api", "api"),
        ]
        for q, pb in cases:
            self.assertEqual(teach.resolve_playbook(q), pb, q)
            out = teach.teach(q)
            self.assertIn("=== Playbook:", out, q)

    def test_playbooks_only_reference_real_lessons_and_labs(self):
        for name, pb in teach.PLAYBOOKS.items():
            for _phase, tool, _guid in pb["steps"]:
                if tool:
                    self.assertIn(tool, teach.TEACH, f"{name} -> {tool}")
            for lab in pb.get("see_also_labs", []):
                self.assertIn(lab, teach.LABS, f"{name} -> {lab}")

    def test_playbook_render_is_ordered_and_safe(self):
        out = teach.render_playbook("web-app", "example.com")
        self.assertIn("(start here)", out)
        self.assertIn("Safety:", out)
        self.assertNotIn("{target}", out)
        self.assertIn("example.com", out)

    def test_named_tool_beats_a_playbook(self):
        # Naming a tool outright must still give that tool's lesson, not a workflow.
        self.assertIn("=== nmap", teach.teach("explain nmap"))

    def test_playbook_questions_are_claimed_by_the_fast_path(self):
        self.assertIsNotNone(teach.looks_like_teach("how do i test a website"))
        self.assertIsNotNone(teach.looks_like_teach("web pentest methodology"))

    def test_help_listing_mentions_labs_and_playbooks(self):
        out = teach.teach("help")
        self.assertIn("practice labs", out)
        self.assertIn("playbook", out.lower())
        self.assertIn("Testing a website", out)


class ToolEngineWiring(unittest.TestCase):
    def test_catalog_and_handlers_registered(self):
        for name in ("teach_tool", "setup_lab"):
            self.assertIn(name, kt.KALI_TOOL_CATALOG, name)
            self.assertIn(name, kt._PY_TOOL_HANDLERS, name)

    def test_teach_tool_runs_and_is_plain_text(self):
        res = kt.run_kali_tool(name="teach_tool", command="explain nmap")
        self.assertTrue(res.get("ok"))
        self.assertIn("nmap", res.get("message", ""))

    def test_setup_lab_without_a_lab_lists_the_labs(self):
        # Empty request: it must NOT run anything, only list the labs it can set up.
        res = kt.run_kali_tool(name="setup_lab", command="")
        self.assertTrue(res.get("ok"))
        self.assertIn("juice", res.get("message", "").lower())
        self.assertNotIn("command", res)         # nothing was executed

    def test_setup_lab_custom_project_without_folder_shows_the_pattern(self):
        res = kt.run_kali_tool(name="setup_lab", command="set up my custom project")
        self.assertTrue(res.get("ok"))
        self.assertIn("docker compose", res.get("message", "").lower())
        self.assertNotIn("command", res)         # nothing was executed


if __name__ == "__main__":
    unittest.main()
