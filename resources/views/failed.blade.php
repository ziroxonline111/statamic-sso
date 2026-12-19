<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="robots" content="noindex, nofollow">
    <meta name="referrer" content="no-referrer">
    <title>{{ $heading }}</title>
    <style>
        :root { color-scheme: light dark; }
        body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1.5rem; box-sizing: border-box; font: 15px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; color: #1f2937; background: #f3f4f6; }
        main { max-width: 28rem; width: 100%; background: #fff; border-radius: 0.75rem; box-shadow: 0 1px 3px rgba(0, 0, 0, 0.08), 0 8px 24px rgba(0, 0, 0, 0.06); padding: 2rem; }
        h1 { margin: 0 0 0.75rem; font-size: 1.25rem; line-height: 1.3; }
        p { margin: 0 0 1.5rem; color: #4b5563; }
        .actions { display: flex; flex-wrap: wrap; gap: 0.75rem; }
        a { display: inline-block; padding: 0.55rem 1rem; border-radius: 0.5rem; text-decoration: none; font-weight: 500; border: 1px solid #d1d5db; color: #1f2937; background: #fff; }
        a.primary { background: #4f46e5; border-color: #4f46e5; color: #fff; }
        a:focus-visible { outline: 3px solid #a5b4fc; outline-offset: 2px; }
        @media (prefers-color-scheme: dark) {
            body { background: #111827; color: #f3f4f6; }
            main { background: #1f2937; box-shadow: none; }
            p { color: #d1d5db; }
            a { background: #1f2937; color: #f3f4f6; border-color: #4b5563; }
        }
    </style>
</head>
<body>
    <main>
        <h1>{{ $heading }}</h1>
        <p>{{ $message }}</p>
        <div class="actions">
            @if ($retry)
                <a class="primary" href="{{ $retry }}">{{ __('Try again') }}</a>
            @endif
            <a href="{{ $back }}">{{ __('Back to the sign-in page') }}</a>
        </div>
    </main>
</body>
</html>
