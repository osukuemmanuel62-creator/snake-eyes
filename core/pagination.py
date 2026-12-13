from __future__ import annotations


def pagination_context(request, page_obj) -> dict:
    """Extra template context for the shared pagination partial."""
    params = request.GET.copy()
    params.pop("page", None)
    paginator = page_obj.paginator
    return {
        "querystring": params.urlencode(),
        "page_range": list(paginator.get_elided_page_range(page_obj.number, on_each_side=1, on_ends=1)),
        "ellipsis": paginator.ELLIPSIS,
    }
