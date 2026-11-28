from django.apps import AppConfig


class SentinelConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "sentinel"
    verbose_name = "Assistant safety"

    def ready(self):
        from . import worker

        if worker.should_start():
            worker.start()
