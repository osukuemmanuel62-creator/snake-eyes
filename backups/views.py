from __future__ import annotations

from django.contrib import messages
from django.contrib.auth.mixins import LoginRequiredMixin
from django.core.paginator import Paginator
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404, redirect
from django.views.decorators.http import require_GET, require_POST
from django.views.generic import DetailView, TemplateView

from accounts.models import Role
from accounts.permissions import AdminRequiredMixin
from audit import services as audit
from audit.activity import Phase6Action
from core.pagination import pagination_context
from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.exceptions import PermissionDenied

from . import services
from .forms import CreateBackupForm, DeleteForm, StageForm, UploadBackupForm
from .models import BackupRecord, RestoreRecord


def _admin_only(request) -> None:
    if not request.user.is_admin_role or not request.user.is_active:
        raise PermissionDenied


class BackupListView(AdminRequiredMixin, TemplateView):
    template_name = "backups/list.html"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        req = self.request
        qs = BackupRecord.objects.all()
        if req.GET.get("show") != "deleted":
            qs = qs.exclude(status=BackupRecord.Status.DELETED)
        page = Paginator(qs, 15).get_page(req.GET.get("page"))
        live = services.live_db_path()
        ctx.update(
            backups=page, page_obj=page, show_deleted=req.GET.get("show") == "deleted",
            create_form=kwargs.get("create_form") or CreateBackupForm(), upload_form=kwargs.get("upload_form") or UploadBackupForm(),
            sqlite=services.is_sqlite(), backup_root=str(services.backup_root()), live_path=str(live) if live else "",
            latest=BackupRecord.objects.filter(status=BackupRecord.Status.VALID).first(),
            max_upload_mb=settings.BACKUP_MAX_UPLOAD_BYTES // (1024 * 1024),
            restores=RestoreRecord.objects.select_related("backup")[:5],
        )
        ctx.update(pagination_context(req, page))
        return ctx


class BackupDetailView(AdminRequiredMixin, DetailView):
    template_name = "backups/detail.html"
    model = BackupRecord
    context_object_name = "backup"

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx.update(stage_form=kwargs.get("stage_form") or StageForm(), delete_form=kwargs.get("delete_form") or DeleteForm(),
                   restores=self.object.restores.all()[:10])
        latest = ctx["restores"][0] if ctx["restores"] else None
        if latest is not None:
            ctx["instructions"] = services.restore_instructions(latest)
        return ctx


def _flash(request, form):
    for errors in form.errors.values():
        for error in errors:
            messages.error(request, str(error))


@login_required
@require_POST
def create(request):
    _admin_only(request)
    form = CreateBackupForm(request.POST)
    if not form.is_valid():
        _flash(request, form)
        return redirect("backups:list")
    try:
        record = services.create_backup(request.user, form.cleaned_data["note"], request)
    except services.BackupError as exc:
        messages.error(request, str(exc))
        return redirect("backups:list")
    messages.success(request, f"{record.backup_id} was created and validated.")
    return redirect("backups:detail", pk=record.pk)


@login_required
@require_POST
def upload(request):
    _admin_only(request)
    form = UploadBackupForm(request.POST, request.FILES)
    if not form.is_valid():
        _flash(request, form)
        return redirect("backups:list")
    try:
        record = services.register_upload(request.user, form.cleaned_data["file"], form.cleaned_data["note"], request)
    except services.BackupError as exc:
        messages.error(request, str(exc))
        return redirect("backups:list")
    messages.success(request, f"{record.backup_id} was uploaded and passed validation.")
    return redirect("backups:detail", pk=record.pk)


@login_required
@require_POST
def verify(request, pk):
    _admin_only(request)
    record = get_object_or_404(BackupRecord, pk=pk)
    try:
        services.verify(record, request.user, request)
    except services.BackupError as exc:
        messages.error(request, str(exc))
    else:
        (messages.success if record.status == BackupRecord.Status.VALID else messages.error)(
            request, "The backup is valid." if record.status == BackupRecord.Status.VALID else "The backup did not pass validation. See the details below.")
    return redirect("backups:detail", pk=pk)


@login_required
@require_POST
def stage(request, pk):
    _admin_only(request)
    record = get_object_or_404(BackupRecord, pk=pk)
    form = StageForm(request.POST)
    if not form.is_valid():
        _flash(request, form)
        return redirect("backups:detail", pk=pk)
    try:
        services.stage_restore(record, request.user, request)
    except services.BackupError as exc:
        messages.error(request, str(exc))
    else:
        messages.success(request, "A validated restore copy was prepared. The live database was not changed. Follow the steps below to use it.")
    return redirect("backups:detail", pk=pk)


@login_required
@require_POST
def delete(request, pk):
    _admin_only(request)
    record = get_object_or_404(BackupRecord, pk=pk)
    form = DeleteForm(request.POST)
    if not form.is_valid():
        _flash(request, form)
        return redirect("backups:detail", pk=pk)
    try:
        services.delete_backup(record, request.user, request)
    except services.BackupError as exc:
        messages.error(request, str(exc))
        return redirect("backups:detail", pk=pk)
    messages.success(request, "The backup file was deleted. Its history entry is kept.")
    return redirect("backups:list")


@login_required
@require_GET
def download(request, pk):
    _admin_only(request)
    record = get_object_or_404(BackupRecord, pk=pk)
    if not record.file_available:
        raise Http404
    try:
        path = services.path_of(record)
    except services.BackupError:
        raise Http404 from None
    if not path.is_file():
        raise Http404
    audit.record(Phase6Action.BACKUP_DOWNLOADED, request=request, target=record.backup_id, detail=record.filename)
    response = FileResponse(open(path, "rb"), as_attachment=True, filename=record.filename, content_type="application/octet-stream")
    response["Cache-Control"] = "no-store"
    return response
