"""Admin panels: operator panels a site hangs off the framework's /admin page.

/admin is a single page of collapsible folders: the built-in Users panel plus
one folder per panel a site registers. A site registers a panel at import time
(the same pattern as register_user_purge) with a label and a ``fragment``
callable that returns the HTML the folder shows when expanded. The framework
renders each fragment inside its folder.
"""
from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class AdminPanel:
    """One folder on the /admin page: a label plus the content it shows.

    ``fragment`` is a callable returning the HTML shown when the folder is
    expanded (typically ``render_template`` of a fragment template)."""

    label: str
    fragment: Callable[[], str]


_PANELS = []


def register_admin_panel(label, fragment):
    """Declare a panel shown as a folder on the /admin page.

    Call at import time. ``fragment`` is a callable returning an HTML string."""
    if not isinstance(label, str) or not label.strip():
        raise ValueError("an admin panel needs a non-empty label")
    if not callable(fragment):
        raise ValueError("an admin panel needs a fragment callable")
    _PANELS.append(AdminPanel(label.strip(), fragment))
    return fragment


def list_admin_panels():
    """The registered panels, in registration order."""
    return list(_PANELS)
