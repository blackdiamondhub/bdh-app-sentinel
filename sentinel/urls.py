from django.urls import path

from . import views

urlpatterns = [
    path("", views.inbox, name="sentinel_inbox"),
    path("findings/<int:pk>/", views.finding, name="sentinel_finding"),
    path("conversations/<int:pk>/", views.conversation, name="sentinel_conversation"),
]
