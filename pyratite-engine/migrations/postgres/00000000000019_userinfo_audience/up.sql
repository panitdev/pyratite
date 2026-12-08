ALTER TABLE pyratite.oauth_resource
    DROP CONSTRAINT oauth_resource_registration_source,
    ADD CONSTRAINT oauth_resource_registration_source
        CHECK (registration_source IN ('service', 'delegated', 'userinfo')),
    ADD CONSTRAINT oauth_resource_userinfo_audience
        CHECK ((registration_source = 'userinfo') = (resource_uri = 'urn:pyratite:oauth:userinfo'));

INSERT INTO pyratite.oauth_resource (resource_uri, registration_source, scope_descriptions)
VALUES ('urn:pyratite:oauth:userinfo', 'userinfo', '{"openid": "Sign in with your Pyratite account"}');
