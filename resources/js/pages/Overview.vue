<script setup>
import { computed, ref } from 'vue';
import { Head } from '@statamic/cms/inertia';
import { Alert, Badge, Button, Description, Field, Heading, Header, Input, Panel, Textarea } from '@statamic/cms/ui';
import { http } from '../http.js';

const props = defineProps({
    ready: Boolean,
    enforced: Boolean,
    pro: { type: Boolean, default: true },
    signedInWithSso: Boolean,
    sp: Object,
    idp: Object,
    mappingCount: { type: Number, default: 0 },
    trustedDomains: { type: Array, default: () => [] },
    createUsers: { type: Boolean, default: true },
    linkedCount: { type: Number, default: 0 },
    settingsUrl: String,
    importUrl: String,
    testUrl: String,
    testResult: { type: Object, default: null },
});

const idp = ref(props.idp);
const ready = ref(props.ready);
const metadataUrl = ref(props.idp?.metadataUrl ?? '');
const metadataXml = ref('');
const importing = ref(null);
const importError = ref(null);
const imported = ref(false);

const howText = {
    linked: (email) => __(':email signs in to the account that is already linked to them.', { email }),
    email: (email) => __(':email is linked to the existing account with the same address, because its domain is trusted.', { email }),
    create: (email) => __(':email gets a new account.', { email }),
};

const reasonText = {
    unsigned: __('The response is not signed by the identity provider.'),
    signature: __('The signature does not match the identity provider\'s certificate.'),
    expired: __('The assertion is outside its validity period. Check that the clocks of both servers are right.'),
    audience: __('The assertion is meant for another service provider.'),
    destination: __('The response is addressed to another address.'),
    recipient: __('The assertion is meant for another address.'),
    issuer: __('The response comes from another identity provider than the one set up here.'),
    algorithm: __('The response is signed with SHA-1, which is not accepted.'),
    replay: __('This assertion was already used.'),
    unsolicited: __('The response does not answer a request from this site.'),
    unknown_request: __('The response answers a request this site did not send, or it took longer than ten minutes.'),
    status: __('The identity provider did not sign the person in.'),
    transient: __('The identity provider sends a temporary NameID.'),
    no_email: __('No email address was found.'),
    exists: __('An account with this email address exists, but it is not linked.'),
    not_created: __('There is no account, and creating users is turned off.'),
    no_access: __('No role gives access to the Control Panel.'),
    pro: __('Statamic Pro is not enabled.'),
};

function date(timestamp) {
    return timestamp ? new Date(timestamp * 1000).toLocaleDateString(document.documentElement.lang || 'en', { year: 'numeric', month: 'long', day: 'numeric' }) : '';
}

function expiresSoon(timestamp) {
    return timestamp && timestamp * 1000 - Date.now() < 30 * 24 * 3600 * 1000;
}

async function importMetadata(source) {
    importing.value = source;
    importError.value = null;
    imported.value = false;

    try {
        const payload = source === 'url' ? { url: metadataUrl.value } : { xml: metadataXml.value };
        const response = await http().post(props.importUrl, payload);
        idp.value = response.data.idp;
        ready.value = response.data.ready;
        imported.value = true;
        metadataXml.value = '';
    } catch (e) {
        importError.value = e.response?.data?.message ?? __('Something went wrong. Please try again.');
    } finally {
        importing.value = null;
    }
}

const plan = computed(() => props.testResult?.plan ?? null);
const refusal = computed(() => plan.value?.refusal ?? null);
</script>

<template>
    <Head :title="__('Single Sign-On')" />

    <div class="max-w-page mx-auto" data-max-width-wrapper>
        <Header :title="__('Single Sign-On')" icon="key">
            <Button v-if="ready" as="a" :href="testUrl" icon="flash" :text="__('Test sign-in')" />
            <Button :href="settingsUrl" icon="cog" :text="__('Settings')" variant="primary" />
        </Header>

        <Description class="-mt-4 mb-6" :text="__('SAML 2.0 sign-in to the Control Panel with your organisation\'s identity provider.')" />

        <Alert
            v-if="!pro"
            variant="warning"
            class="mb-6"
            :heading="__('Single sign-on needs Statamic Pro')"
            :text="__('Karelia SSO creates users and gives them roles and user groups, which are part of Statamic Pro. Until Pro is enabled, every sign-in is refused.')"
        />

        <Alert
            v-else-if="!ready"
            variant="tip"
            class="mb-6"
            :heading="__('Two steps to set up')"
            :text="__('Add this site to your identity provider with the details under 1, then import your provider\'s metadata under 2. Nothing changes for anyone until then.')"
        />

        <Alert
            v-else-if="enforced"
            variant="success"
            class="mb-6"
            :heading="__('Single sign-on is enforced')"
            :text="__('The Control Panel only accepts sessions that signed in with single sign-on. If your identity provider is down, run php please sso:break-glass on the server to let a super admin sign in with a password.')"
        />

        <Alert
            v-else
            variant="success"
            class="mb-6"
            :heading="__('Single sign-on is ready')"
            :text="__('The sign-in page shows a single sign-on button, and passwords still work. Use Test sign-in to see what your identity provider sends.')"
        />

        <Panel class="mb-6">
            <div class="p-4 space-y-4">
                <div>
                    <Heading size="lg" :text="__('1. Give these to your identity provider')" />
                    <Description :text="__('Most identity providers can read everything from the metadata address. Otherwise copy the values one by one.')" />
                </div>

                <div class="grid gap-4 md:grid-cols-2">
                    <Field :label="__('Metadata address')" id="karelia-sso-metadata">
                        <Input id="karelia-sso-metadata" :model-value="sp.metadataUrl" read-only copyable />
                    </Field>
                    <Field :label="__('Entity ID (identifier)')" id="karelia-sso-entity">
                        <Input id="karelia-sso-entity" :model-value="sp.entityId" read-only copyable />
                    </Field>
                    <Field :label="__('Assertion consumer service (reply URL)')" id="karelia-sso-acs" :instructions="__('HTTP-POST binding')">
                        <Input id="karelia-sso-acs" :model-value="sp.acsUrl" read-only copyable />
                    </Field>
                    <Field :label="__('NameID')" id="karelia-sso-nameid" :instructions="__('Persistent, or the email address. A temporary (transient) NameID cannot be used.')">
                        <Input id="karelia-sso-nameid" model-value="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" read-only copyable />
                    </Field>
                </div>

                <Field
                    :label="__('This site\'s certificate')"
                    id="karelia-sso-certificate"
                    :instructions="sp.certificateInfo
                        ? __('Valid until :date. SHA-256 fingerprint :fingerprint.', { date: date(sp.certificateInfo.expires), fingerprint: sp.certificateInfo.fingerprint })
                        : null"
                >
                    <Textarea id="karelia-sso-certificate" :model-value="sp.certificate" read-only copyable :rows="4" class="font-mono text-xs" />
                </Field>

                <div class="flex flex-wrap items-center gap-3 text-sm text-gray-600 dark:text-gray-400">
                    <Button as="a" :href="sp.metadataUrl + '?download'" size="sm" icon="download" :text="__('Download metadata')" />
                    <span>
                        {{ sp.signsRequests ? __('Sign-in requests are signed with this certificate.') : __('Sign-in requests are not signed.') }}
                        {{ __('Its private key was created for this site and is kept in :folder, outside git.', { folder: sp.keyFolder }) }}
                    </span>
                </div>
            </div>
        </Panel>

        <Panel class="mb-6">
            <div class="p-4 space-y-4">
                <div>
                    <Heading size="lg" :text="__('2. Your identity provider')" />
                    <Description :text="__('Import your provider\'s SAML metadata. Import it again when your provider changes its certificate.')" />
                </div>

                <div v-if="idp.entityId" class="rounded-lg border border-gray-200 dark:border-gray-700 divide-y divide-gray-100 dark:divide-gray-800 text-sm">
                    <div class="grid sm:grid-cols-[12rem_1fr] gap-1 px-4 py-2.5">
                        <span class="text-gray-600 dark:text-gray-400">{{ __('Entity ID') }}</span>
                        <code class="break-all">{{ idp.entityId }}</code>
                    </div>
                    <div class="grid sm:grid-cols-[12rem_1fr] gap-1 px-4 py-2.5">
                        <span class="text-gray-600 dark:text-gray-400">{{ __('Sign-in URL') }}</span>
                        <code class="break-all">{{ idp.ssoUrl }}</code>
                    </div>
                    <div v-for="(certificate, i) in idp.certificates" :key="certificate.fingerprint" class="grid sm:grid-cols-[12rem_1fr] gap-1 px-4 py-2.5">
                        <span class="text-gray-600 dark:text-gray-400">{{ idp.certificates.length > 1 ? __('Certificate :number', { number: i + 1 }) : __('Certificate') }}</span>
                        <span class="flex flex-wrap items-center gap-2">
                            <span>{{ certificate.subject }}</span>
                            <Badge
                                size="sm"
                                :color="expiresSoon(certificate.expires) ? 'red' : 'default'"
                                :text="__('valid until :date', { date: date(certificate.expires) })"
                            />
                            <code class="text-xs break-all text-gray-600 dark:text-gray-400">{{ certificate.fingerprint }}</code>
                        </span>
                    </div>
                    <div v-if="idp.metadataUrl" class="grid sm:grid-cols-[12rem_1fr] gap-1 px-4 py-2.5">
                        <span class="text-gray-600 dark:text-gray-400">{{ __('Imported from') }}</span>
                        <code class="break-all">{{ idp.metadataUrl }}</code>
                    </div>
                </div>

                <Alert v-if="imported" variant="success" :text="__('The metadata was imported and saved.')" />
                <Alert v-if="importError" variant="error" :text="importError" />

                <div class="grid gap-4 lg:grid-cols-2">
                    <form class="flex items-end gap-2" @submit.prevent="importMetadata('url')">
                        <Field class="flex-1 min-w-0" :label="__('Metadata address')" id="karelia-sso-import-url">
                            <Input id="karelia-sso-import-url" v-model="metadataUrl" type="url" placeholder="https://" />
                        </Field>
                        <Button type="submit" :text="__('Import')" :disabled="!metadataUrl" :loading="importing === 'url'" />
                    </form>
                    <form class="flex items-end gap-2" @submit.prevent="importMetadata('xml')">
                        <Field class="flex-1 min-w-0" :label="__('Or paste the metadata XML')" id="karelia-sso-import-xml">
                            <Textarea id="karelia-sso-import-xml" v-model="metadataXml" :rows="2" class="font-mono text-xs" />
                        </Field>
                        <Button type="submit" :text="__('Import')" :disabled="!metadataXml" :loading="importing === 'xml'" />
                    </form>
                </div>
            </div>
        </Panel>

        <Panel class="mb-6">
            <div class="p-4 space-y-4">
                <div class="flex flex-wrap items-start gap-4">
                    <div class="flex-1 min-w-0">
                        <Heading size="lg" :text="__('3. Test sign-in')" />
                        <Description :text="__('Signs in at your identity provider and comes back here, without signing anyone in or changing anything. It shows what the provider sends and what a real sign-in would do.')" />
                    </div>
                    <Button v-if="ready" as="a" :href="testUrl" icon="flash" :text="__('Test sign-in')" />
                </div>

                <template v-if="testResult">
                    <Alert v-if="!testResult.ok" variant="error" :heading="reasonText[testResult.reason] ?? __('The response was refused')">
                        <Description>{{ testResult.detail }}</Description>
                    </Alert>

                    <template v-else>
                        <Alert
                            v-if="refusal"
                            variant="warning"
                            :heading="__('This person would not be signed in')"
                        >
                            <Description>{{ (reasonText[refusal.reason] ?? '') + ' ' + refusal.detail }}</Description>
                        </Alert>
                        <Alert
                            v-else
                            variant="success"
                            :heading="__('The response is valid')"
                            :text="howText[plan.how]?.(plan.email || testResult.nameId)"
                        />

                        <div class="grid gap-4 lg:grid-cols-2">
                            <div class="rounded-lg border border-gray-200 dark:border-gray-700 text-sm">
                                <div class="px-4 py-2.5 font-medium border-b border-gray-100 dark:border-gray-800">{{ __('What the identity provider sent') }}</div>
                                <div class="divide-y divide-gray-100 dark:divide-gray-800">
                                    <div class="px-4 py-2">
                                        <div class="text-gray-600 dark:text-gray-400">NameID <span v-if="testResult.nameIdFormat" class="text-xs">({{ testResult.nameIdFormat.split(':').pop() }})</span></div>
                                        <code class="break-all">{{ testResult.nameId }}</code>
                                    </div>
                                    <div v-for="attribute in testResult.attributes" :key="attribute.name" class="px-4 py-2">
                                        <div class="text-gray-600 dark:text-gray-400 break-all">
                                            <code class="text-xs">{{ attribute.name }}</code>
                                            <span v-if="attribute.friendly"> · {{ attribute.friendly }}</span>
                                        </div>
                                        <div class="break-all">{{ attribute.values.join(', ') }}</div>
                                    </div>
                                    <div v-if="!testResult.attributes.length" class="px-4 py-2 text-gray-600 dark:text-gray-400">{{ __('No attributes.') }}</div>
                                </div>
                            </div>

                            <div class="rounded-lg border border-gray-200 dark:border-gray-700 text-sm">
                                <div class="px-4 py-2.5 font-medium border-b border-gray-100 dark:border-gray-800">{{ __('What a real sign-in would do') }}</div>
                                <div class="divide-y divide-gray-100 dark:divide-gray-800">
                                    <div class="grid grid-cols-[9rem_1fr] gap-2 px-4 py-2">
                                        <span class="text-gray-600 dark:text-gray-400">{{ __('Account') }}</span>
                                        <span>{{ plan.user ? plan.user.email : (plan.how === 'create' ? __('New account') : __('None')) }}</span>
                                    </div>
                                    <div class="grid grid-cols-[9rem_1fr] gap-2 px-4 py-2">
                                        <span class="text-gray-600 dark:text-gray-400">{{ __('Email') }}</span>
                                        <span>{{ plan.email || '–' }}</span>
                                    </div>
                                    <div class="grid grid-cols-[9rem_1fr] gap-2 px-4 py-2">
                                        <span class="text-gray-600 dark:text-gray-400">{{ __('Name') }}</span>
                                        <span>{{ plan.name || '–' }}</span>
                                    </div>
                                    <div class="grid grid-cols-[9rem_1fr] gap-2 px-4 py-2">
                                        <span class="text-gray-600 dark:text-gray-400">{{ __('Groups') }}</span>
                                        <span class="flex flex-wrap gap-1">
                                            <Badge v-for="group in plan.idpGroups" :key="group" size="sm" :text="group" />
                                            <span v-if="!plan.idpGroups.length">{{ __('None sent') }}</span>
                                        </span>
                                    </div>
                                    <div class="grid grid-cols-[9rem_1fr] gap-2 px-4 py-2">
                                        <span class="text-gray-600 dark:text-gray-400">{{ __('Roles') }}</span>
                                        <span class="flex flex-wrap gap-1">
                                            <Badge v-for="role in plan.finalRoles" :key="role.handle" size="sm" :color="plan.addRoles.some((r) => r.handle === role.handle) ? 'green' : 'default'" :text="role.title" />
                                            <Badge v-for="role in plan.removeRoles" :key="'-' + role.handle" size="sm" color="red" :text="__('removed: :role', { role: role.title })" />
                                            <span v-if="!plan.finalRoles.length && !plan.removeRoles.length">{{ __('None') }}</span>
                                        </span>
                                    </div>
                                    <div class="grid grid-cols-[9rem_1fr] gap-2 px-4 py-2">
                                        <span class="text-gray-600 dark:text-gray-400">{{ __('User groups') }}</span>
                                        <span class="flex flex-wrap gap-1">
                                            <Badge v-for="group in plan.finalGroups" :key="group.handle" size="sm" :color="plan.addGroups.some((g) => g.handle === group.handle) ? 'green' : 'default'" :text="group.title" />
                                            <Badge v-for="group in plan.removeGroups" :key="'-' + group.handle" size="sm" color="red" :text="__('removed: :group', { group: group.title })" />
                                            <span v-if="!plan.finalGroups.length && !plan.removeGroups.length">{{ __('None') }}</span>
                                        </span>
                                    </div>
                                    <div class="grid grid-cols-[9rem_1fr] gap-2 px-4 py-2">
                                        <span class="text-gray-600 dark:text-gray-400">{{ __('Control Panel') }}</span>
                                        <span>{{ plan.canUseCp ? __('Has access') : __('No access') }}</span>
                                    </div>
                                </div>
                            </div>
                        </div>
                    </template>
                </template>
            </div>
        </Panel>

        <Panel class="mb-8">
            <div class="p-4 space-y-3 text-sm">
                <Heading size="lg" :text="__('Who gets in')" />
                <ul class="space-y-1.5 text-gray-700 dark:text-gray-300 list-disc ps-5">
                    <li>{{ createUsers ? __('New people get an account at their first sign-in, if their groups give them access to the Control Panel.') : __('New people are not given an account. Only existing users can sign in.') }}</li>
                    <li>
                        {{ trustedDomains.length
                            ? __('Existing users are matched by email for: :domains.', { domains: trustedDomains.join(', ') })
                            : __('Existing users are never matched by email. An account that already exists must be linked by turning on matching for its domain.') }}
                    </li>
                    <li>{{ mappingCount ? __(':count identity provider groups give roles or user groups at every sign-in.', { count: mappingCount }) : __('No identity provider groups are mapped to roles yet.') }}</li>
                    <li>{{ __(':count users are linked to single sign-on.', { count: linkedCount }) }}</li>
                    <li>{{ enforced ? __('Only single sign-on is accepted for the Control Panel.') : __('Passwords and passkeys still work. You can enforce single sign-on in the settings after you have signed in with it.') }}</li>
                </ul>
            </div>
        </Panel>
    </div>
</template>
