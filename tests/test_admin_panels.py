"""Admin panel hook tests: a site's registered panels render as folders on /admin."""
import re

import pytest

from rhymes_with_soot.admin import list_admin_panels, register_admin_panel
from rhymes_with_soot.admin import panels as panels_mod

from tests.helpers import login, make_user

GOOD_PW = "Sup3r-Secret!pw"


@pytest.fixture
def clean_panels():
    """The panel registry is process-wide; keep tests from leaking registrations."""
    saved = list(panels_mod._PANELS)
    panels_mod._PANELS.clear()
    yield
    panels_mod._PANELS[:] = saved


def test_register_and_list(clean_panels):
    register_admin_panel("Reports", lambda: "<p>Reports</p>")
    (panel,) = list_admin_panels()
    assert panel.label == "Reports"
    assert panel.fragment() == "<p>Reports</p>"


def test_register_rejects_bad_args(clean_panels):
    with pytest.raises(ValueError):
        register_admin_panel("", lambda: "")
    with pytest.raises(ValueError):
        register_admin_panel("Reports", "not callable")
    assert list_admin_panels() == []


def test_panel_fragment_renders_in_folder(app, clean_panels):
    register_admin_panel("Reports", lambda: "<p>Reports content</p>")
    make_user(app, "root", GOOD_PW, role="admin")
    client = app.test_client()
    login(client, "root", GOOD_PW)
    body = client.get("/admin").get_data(as_text=True)
    assert 'class="admin-folder"' in body
    assert "Reports content" in body
    assert "Reports" in body


def test_folders_collapsed_by_default(app, clean_panels):
    register_admin_panel("Reports", lambda: "<p>Reports content</p>")
    make_user(app, "root", GOOD_PW, role="admin")
    client = app.test_client()
    login(client, "root", GOOD_PW)
    body = client.get("/admin").get_data(as_text=True)
    assert 'class="admin-folder" open' not in body


def test_users_folder_opens_with_selected_user(app, clean_panels):
    make_user(app, "root", GOOD_PW, role="admin")
    client = app.test_client()
    login(client, "root", GOOD_PW)
    assert 'class="admin-folder" open' not in \
        client.get("/admin").get_data(as_text=True)
    assert 'class="admin-folder" open' in \
        client.get("/admin?user=root").get_data(as_text=True)


def test_admin_page_without_panels_lists_only_users(app, clean_panels):
    # The Users panel is a framework panel, so the page always has at least
    # one folder; with no site panels registered it has only Users.
    make_user(app, "root", GOOD_PW, role="admin")
    client = app.test_client()
    login(client, "root", GOOD_PW)
    body = client.get("/admin").get_data(as_text=True)
    folders = re.findall(r'<details class="admin-folder"', body)
    assert len(folders) == 1
    assert "Users" in body
