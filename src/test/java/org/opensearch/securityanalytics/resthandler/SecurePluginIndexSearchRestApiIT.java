/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.resthandler;

import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.io.entity.EntityUtils;
import org.apache.hc.core5.http.io.entity.StringEntity;
import org.junit.After;
import org.junit.Before;
import org.opensearch.client.Response;
import org.opensearch.client.ResponseException;
import org.opensearch.client.RestClient;
import org.opensearch.commons.rest.SecureRestClientBuilder;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.securityanalytics.SecurityAnalyticsPlugin;
import org.opensearch.securityanalytics.SecurityAnalyticsRestTestCase;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Checks, with the security plugin on, that a user with only security analytics permissions gets no document of an index
 * it cannot read through the search APIs of the plugin's own indices, and that the searches the plugin accepts still
 * work for that user.
 */
public class SecurePluginIndexSearchRestApiIT extends SecurityAnalyticsRestTestCase {

    private static final String USER = "sap_plugin_index_searcher";
    private static final String ROLE = "sap_plugin_index_search_only";
    private static final String OTHER_INDEX = "sap-plugin-index-search-other";
    private static final String OTHER_VALUE = "value-in-other-index";

    /** The search APIs over the plugin's indices, with the name each one uses in its refusal. */
    private static final Map<String, String> SEARCH_APIS = new LinkedHashMap<>();

    static {
        SEARCH_APIS.put(SecurityAnalyticsPlugin.DETECTOR_BASE_URI + "/_search", "detector");
        SEARCH_APIS.put(SecurityAnalyticsPlugin.RULE_BASE_URI + "/_search?pre_packaged=true", "rule");
        SEARCH_APIS.put(SecurityAnalyticsPlugin.CORRELATION_RULES_BASE_URI + "/_search", "correlation rule");
        SEARCH_APIS.put(SecurityAnalyticsPlugin.CUSTOM_LOG_TYPE_URI + "/_search", "log type");
        SEARCH_APIS.put(SecurityAnalyticsPlugin.THREAT_INTEL_SOURCE_URI + "/_search", "threat intel source config");
        SEARCH_APIS.put(SecurityAnalyticsPlugin.THREAT_INTEL_MONITOR_URI + "/_search", "threat intel monitor");
    }

    private RestClient userClient;

    @Before
    public void createUserAndOtherIndex() throws IOException {
        if (!securityEnabled()) {
            return;
        }
        createIndexAsAdmin(OTHER_INDEX, "{\"mappings\": {\"properties\": {\"vals\": {\"type\": \"keyword\"},"
                + " \"name\": {\"type\": \"text\"}}}}");
        makeRequest(client(), "PUT", OTHER_INDEX + "/_doc/1", Map.of("refresh", "true"),
                json("{\"vals\": [\"" + OTHER_VALUE + "\"], \"name\": \"" + OTHER_VALUE + "\"}"));
        // Every security analytics action, and search on an index pattern that does not match the other index.
        createUserWithDataAndCustomRole(USER, USER, ROLE, new String[] {},
                List.of("cluster:admin/opensearch/securityanalytics/*"), List.of("indices:data/read/search*"),
                List.of("sap-plugin-index-search-own"));
        userClient = new SecureRestClientBuilder(getClusterHosts().toArray(new HttpHost[0]), isHttps(), USER, password)
                .setSocketTimeout(60000)
                .build();
    }

    @After
    public void deleteUserAndOtherIndex() throws IOException {
        if (!securityEnabled()) {
            return;
        }
        if (userClient != null) {
            userClient.close();
        }
        deleteUser(USER);
        tryDeletingRole(ROLE);
        deleteIndex(OTHER_INDEX);
    }

    public void testTheUserCannotReadTheOtherIndexDirectly() throws IOException {
        if (!securityEnabled()) {
            return;
        }
        ResponseException e = expectThrows(ResponseException.class, () -> makeRequest(userClient, "POST",
                OTHER_INDEX + "/_search", Collections.emptyMap(), json("{\"query\": {\"match_all\": {}}}")));
        assertEquals(RestStatus.FORBIDDEN.getStatus(), e.getResponse().getStatusLine().getStatusCode());
    }

    public void testAMatchAllSearchIsAcceptedOnEachApi() throws IOException {
        if (!securityEnabled()) {
            return;
        }
        for (String api : SEARCH_APIS.keySet()) {
            Response response = makeRequest(userClient, "POST", api, Collections.emptyMap(), json("{\"query\": {\"match_all\": {}}}"));
            assertEquals(api, RestStatus.OK.getStatus(), response.getStatusLine().getStatusCode());
        }
    }

    public void testEachShapeThatReadsTheOtherIndexIsRefusedOnEachApi() throws IOException {
        if (!securityEnabled()) {
            return;
        }
        String lookup = "{\"terms\": {\"name\": {\"index\": \"" + OTHER_INDEX + "\", \"id\": \"1\", \"path\": \"vals\"}}}";
        Map<String, String> shapes = new LinkedHashMap<>();
        shapes.put("query [more_like_this]", "{\"query\": {\"more_like_this\": {\"fields\": [\"name\"],"
                + " \"like\": [{\"_index\": \"" + OTHER_INDEX + "\", \"_id\": \"1\"}], \"min_term_freq\": 1, \"min_doc_freq\": 1}}}");
        shapes.put("query [wrapper]", "{\"query\": {\"wrapper\": {\"query\": \""
                + Base64.getEncoder().encodeToString(lookup.getBytes(StandardCharsets.UTF_8)) + "\"}}}");
        shapes.put("source field [post_filter]", "{\"query\": {\"match_all\": {}}, \"post_filter\": " + lookup + "}");
        shapes.put("source field [aggregations]", "{\"size\": 0, \"query\": {\"match_all\": {}},"
                + " \"aggs\": {\"f\": {\"filter\": " + lookup + "}}}");
        shapes.put("source field [highlight]", "{\"query\": {\"match_all\": {}},"
                + " \"highlight\": {\"fields\": {\"name\": {}}, \"highlight_query\": " + lookup + "}}");
        shapes.put("source field [search_pipeline]", "{\"query\": {\"match_all\": {}}, \"search_pipeline\":"
                + " {\"request_processors\": [{\"filter_query\": {\"query\": " + lookup + "}}]}}");
        for (Map.Entry<String, String> api : SEARCH_APIS.entrySet()) {
            for (Map.Entry<String, String> shape : shapes.entrySet()) {
                String context = api.getKey() + " " + shape.getKey();
                Response response = response(api.getKey(), shape.getValue());
                String body = body(response);
                assertEquals(context + " " + body, RestStatus.BAD_REQUEST.getStatus(), response.getStatusLine().getStatusCode());
                assertTrue(context + " " + body, body.contains(shape.getKey() + " is not accepted in " + api.getValue() + " search"));
                assertFalse(context, body.contains(OTHER_VALUE));
            }
        }
    }

    /** Sends a search as the user and returns the response, whether it succeeded or failed. */
    private Response response(String api, String body) throws IOException {
        try {
            return makeRequest(userClient, "POST", api, Collections.emptyMap(), json(body));
        } catch (ResponseException e) {
            return e.getResponse();
        }
    }

    private static StringEntity json(String body) {
        return new StringEntity(body, ContentType.APPLICATION_JSON);
    }

    private static String body(Response response) throws IOException {
        try {
            return response.getEntity() == null ? "" : EntityUtils.toString(response.getEntity(), StandardCharsets.UTF_8);
        } catch (org.apache.hc.core5.http.ParseException e) {
            throw new IOException(e);
        }
    }
}
