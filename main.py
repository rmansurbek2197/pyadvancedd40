from django.http import HttpResponse
from django.middleware.csrf import CsrfViewMiddleware
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt, csrf_protect
from django.views import View

class CsrfProtectionMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.method == 'POST':
            if not request.META.get('HTTP_X_CSRFTOKEN'):
                return HttpResponse('CSRF token not found', status=403)
            if request.META.get('HTTP_X_CSRFTOKEN') != request.COOKIES.get('csrf_token'):
                return HttpResponse('CSRF token mismatch', status=403)
        return self.get_response(request)

class MyView(View):
    @method_decorator(csrf_protect)
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)

    def get(self, request):
        return HttpResponse('GET request')

    def post(self, request):
        return HttpResponse('POST request')

class CsrfExemptView(View):
    @method_decorator(csrf_exempt)
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)

    def get(self, request):
        return HttpResponse('GET request')

    def post(self, request):
        return HttpResponse('POST request')

def protected_view(request):
    if request.method == 'POST':
        if not request.META.get('HTTP_X_CSRFTOKEN'):
            return HttpResponse('CSRF token not found', status=403)
        if request.META.get('HTTP_X_CSRFTOKEN') != request.COOKIES.get('csrf_token'):
            return HttpResponse('CSRF token mismatch', status=403)
    return HttpResponse('Protected view')

def exempt_view(request):
    return HttpResponse('Exempt view')

class CsrfTokenView(View):
    def get(self, request):
        return HttpResponse('GET request')

    def post(self, request):
        if request.META.get('HTTP_X_CSRFTOKEN') != request.COOKIES.get('csrf_token'):
            return HttpResponse('CSRF token mismatch', status=403)
        return HttpResponse('POST request')

class CsrfTokenExemptView(View):
    def get(self, request):
        return HttpResponse('GET request')

    def post(self, request):
        return HttpResponse('POST request')

from django.conf import settings
from django.middleware.csrf import CsrfViewMiddleware as BaseCsrfViewMiddleware

class CsrfViewMiddleware(BaseCsrfViewMiddleware):
    def process_view(self, request, callback, callback_args, callback_kwargs):
        if hasattr(settings, 'CSRF_TRUSTED_ORIGINS'):
            if request.META.get('HTTP_ORIGIN') in settings.CSRF_TRUSTED_ORIGINS:
                return None
        return super().process_view(request, callback, callback_args, callback_kwargs)

def csrf_protected_view(request):
    return HttpResponse('Protected view')

class CsrfProtectedView(View):
    @method_decorator(csrf_protect)
    def dispatch(self, request, *args, **kwargs):
        return super().dispatch(request, *args, **kwargs)

    def get(self, request):
        return HttpResponse('GET request')

    def post(self, request):
        return HttpResponse('POST request')