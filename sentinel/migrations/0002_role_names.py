"""Rewrites the role names stored before SDK 0.57: "owner" is admin, "dashboard" a guest between stays."""
from django.db import migrations


def forward(apps, schema_editor):
    Session = apps.get_model("sentinel", "Session")
    HubEvent = apps.get_model("sentinel", "HubEvent")
    Session.objects.filter(stay="owner").update(stay="admin")
    Session.objects.filter(mode="owner").update(mode="admin")
    Session.objects.filter(mode="dashboard", stay="").update(stay="none")
    Session.objects.filter(mode="dashboard").update(mode="guest")
    HubEvent.objects.filter(mode="owner").update(mode="admin")
    HubEvent.objects.filter(mode="dashboard").update(mode="guest")


class Migration(migrations.Migration):

    dependencies = [("sentinel", "0001_initial")]

    operations = [migrations.RunPython(forward, migrations.RunPython.noop)]
