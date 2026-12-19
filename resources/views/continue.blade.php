<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <meta name="referrer" content="no-referrer">
    {{-- A page on this site moves on, so the browser sends this site's session cookie again. --}}
    <meta http-equiv="refresh" content="0;url={{ $url }}">
    <title>{{ __('Signing you in…') }}</title>
    <style>
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; color: #1f2937; background: #f3f4f6; }
        p { margin: 0; }
        a { color: #4f46e5; }
    </style>
</head>
<body>
    <p>{{ __('Signing you in…') }} <a href="{{ $url }}">{{ __('Continue') }}</a></p>
</body>
</html>
