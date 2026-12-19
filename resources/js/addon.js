import Overview from './pages/Overview.vue';

Statamic.booting(() => {
    Statamic.$inertia.register('statamic-sso::Overview', Overview);
});
