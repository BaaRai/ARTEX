#!/usr/bin/env bash
set -euo pipefail

# Build patched xfce4-whiskermenu-plugin 2.10.1 inside a throwaway Kali Rolling container
# Pins the "SkillsUprise" XDG category directly ABOVE Favorites (index 0).

find /etc/apt -maxdepth 2 -type f \( -name '*.list' -o -name '*.sources' \) -exec sed -i 's|http://http\.kali\.org/kali|http://kali.download/kali|g' {} +
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  build-essential meson ninja-build pkg-config gettext python3 \
  libgtk-3-dev libexo-2-dev libgarcon-1-dev libgarcon-gtk3-1-dev libxfce4panel-2.0-dev \
  libxfce4ui-2-dev libxfce4util-dev libxfconf-0-dev libaccountsservice-dev \
  xfce4-whiskermenu-plugin >/dev/null

echo "=== Verifying Kali stock libwhiskermenu.so install path ==="
dpkg -L xfce4-whiskermenu-plugin | grep 'libwhiskermenu.so'

SRC="/lb-work/whisker-build/xfce4-whiskermenu-plugin-2.10.1"
cd "$SRC"

python3 - <<'PY'
# 1. Add CategoryButton::get_text() to panel-plugin/category-button.h
cb_h = "panel-plugin/category-button.h"
txt = open(cb_h, encoding="utf-8").read()
if "get_text()" not in txt:
    target = "void reload_icon_size();"
    repl = """void reload_icon_size();

\tconst gchar* get_text() const
\t{
\t\treturn gtk_label_get_text(GTK_LABEL(m_label));
\t}"""
    assert target in txt, "category-button.h target missing"
    open(cb_h, "w", encoding="utf-8").write(txt.replace(target, repl, 1))

# 2. Add m_pinned_top_button member to panel-plugin/window.h
win_h = "panel-plugin/window.h"
txt = open(win_h, encoding="utf-8").read()
if "m_pinned_top_button" not in txt:
    target = "CategoryButton* m_default_button;"
    repl = "CategoryButton* m_default_button;\n\tCategoryButton* m_pinned_top_button = nullptr;"
    assert target in txt, "window.h target missing"
    open(win_h, "w", encoding="utf-8").write(txt.replace(target, repl, 1))

# 3. Patch Window::set_categories & Window::reset_default_button in panel-plugin/window.cpp
win_cpp = "panel-plugin/window.cpp"
txt = open(win_cpp, encoding="utf-8").read()
if "SkillsUprise" not in txt:
    old_set = """void WhiskerMenu::Window::set_categories(const std::vector<CategoryButton*>& categories)
{
\tCategoryButton* last_button = m_applications->get_button();
\tfor (auto button : categories)
\t{
\t\tbutton->join_group(last_button);
\t\tlast_button = button;
\t\tgtk_box_pack_start(m_category_buttons, button->get_widget(), false, false, 0);
\t\tconnect(button->get_widget(), "toggled",
\t\t\t[this](GtkToggleButton*)
\t\t\t{
\t\t\t\tcategory_toggled();
\t\t\t});
\t}

\tshow_default_page();
}"""
    new_set = """void WhiskerMenu::Window::set_categories(const std::vector<CategoryButton*>& categories)
{
\tm_pinned_top_button = nullptr;
\tCategoryButton* last_button = m_applications->get_button();
\tfor (auto button : categories)
\t{
\t\tbutton->join_group(last_button);
\t\tlast_button = button;
\t\tgtk_box_pack_start(m_category_buttons, button->get_widget(), false, false, 0);
\t\tif (g_strcmp0(button->get_text(), "SkillsUprise") == 0)
\t\t{
\t\t\tm_pinned_top_button = button;
\t\t\tgtk_box_reorder_child(m_category_buttons, button->get_widget(), 0);
\t\t}
\t\tconnect(button->get_widget(), "toggled",
\t\t\t[this](GtkToggleButton*)
\t\t\t{
\t\t\t\tcategory_toggled();
\t\t\t});
\t}

\treset_default_button();
\tshow_default_page();
}"""
    assert old_set in txt, "set_categories block mismatch"
    txt = txt.replace(old_set, new_set, 1)

    old_reset = """void WhiskerMenu::Window::reset_default_button()
{
\tswitch (wm_settings->default_category)
\t{
\tcase Settings::CategoryRecent:
\t\tm_default_button = m_recent->get_button();
\t\tgtk_box_reorder_child(m_category_buttons, m_recent->get_button()->get_widget(), 0);
\t\tgtk_box_reorder_child(m_category_buttons, m_favorites->get_button()->get_widget(), 1);
\t\tgtk_box_reorder_child(m_category_buttons, m_applications->get_button()->get_widget(), 2);
\t\tbreak;

\tcase Settings::CategoryAll:
\t\tm_default_button = m_applications->get_button();
\t\tgtk_box_reorder_child(m_category_buttons, m_applications->get_button()->get_widget(), 0);
\t\tgtk_box_reorder_child(m_category_buttons, m_favorites->get_button()->get_widget(), 1);
\t\tgtk_box_reorder_child(m_category_buttons, m_recent->get_button()->get_widget(), 2);
\t\tbreak;

\tdefault:
\t\tm_default_button = m_favorites->get_button();
\t\tgtk_box_reorder_child(m_category_buttons, m_favorites->get_button()->get_widget(), 0);
\t\tgtk_box_reorder_child(m_category_buttons, m_recent->get_button()->get_widget(), 1);
\t\tgtk_box_reorder_child(m_category_buttons, m_applications->get_button()->get_widget(), 2);
\t\tbreak;
\t}
}"""
    new_reset = """void WhiskerMenu::Window::reset_default_button()
{
\tconst int offset = m_pinned_top_button ? 1 : 0;
\tif (m_pinned_top_button)
\t{
\t\tgtk_box_reorder_child(m_category_buttons, m_pinned_top_button->get_widget(), 0);
\t}

\tswitch (wm_settings->default_category)
\t{
\tcase Settings::CategoryRecent:
\t\tm_default_button = m_recent->get_button();
\t\tgtk_box_reorder_child(m_category_buttons, m_recent->get_button()->get_widget(), offset + 0);
\t\tgtk_box_reorder_child(m_category_buttons, m_favorites->get_button()->get_widget(), offset + 1);
\t\tgtk_box_reorder_child(m_category_buttons, m_applications->get_button()->get_widget(), offset + 2);
\t\tbreak;

\tcase Settings::CategoryAll:
\t\tm_default_button = m_applications->get_button();
\t\tgtk_box_reorder_child(m_category_buttons, m_applications->get_button()->get_widget(), offset + 0);
\t\tgtk_box_reorder_child(m_category_buttons, m_favorites->get_button()->get_widget(), offset + 1);
\t\tgtk_box_reorder_child(m_category_buttons, m_recent->get_button()->get_widget(), offset + 2);
\t\tbreak;

\tdefault:
\t\tm_default_button = m_favorites->get_button();
\t\tgtk_box_reorder_child(m_category_buttons, m_favorites->get_button()->get_widget(), offset + 0);
\t\tgtk_box_reorder_child(m_category_buttons, m_recent->get_button()->get_widget(), offset + 1);
\t\tgtk_box_reorder_child(m_category_buttons, m_applications->get_button()->get_widget(), offset + 2);
\t\tbreak;
\t}
}"""
    assert old_reset in txt, "reset_default_button block mismatch"
    txt = txt.replace(old_reset, new_reset, 1)
    open(win_cpp, "w", encoding="utf-8").write(txt)
print("Patched Whisker Menu 2.10.1 cleanly!")
PY

rm -rf build-patched
meson setup build-patched --prefix=/usr --libdir=lib/x86_64-linux-gnu --buildtype=release
ninja -C build-patched

OUT_DIR="/build/branding-compiled/whiskermenu"
mkdir -p "$OUT_DIR"
cp build-patched/panel-plugin/libwhiskermenu.so "$OUT_DIR/libwhiskermenu.so"
strip --strip-unneeded "$OUT_DIR/libwhiskermenu.so"

echo "=== Verification of patched libwhiskermenu.so ==="
ls -lh "$OUT_DIR/libwhiskermenu.so"
ldd "$OUT_DIR/libwhiskermenu.so" | grep "not found" && exit 1 || echo "[OK] Zero missing shared libraries"
strings "$OUT_DIR/libwhiskermenu.so" | grep -q "SkillsUprise" && echo "[OK] SkillsUprise pin symbol verified inside binary!"
rm -rf /lb-work/whisker-build
