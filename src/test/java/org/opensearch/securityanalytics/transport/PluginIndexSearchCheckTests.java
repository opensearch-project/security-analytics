/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.transport;

import org.apache.lucene.search.join.ScoreMode;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.common.settings.Settings;
import org.opensearch.common.xcontent.json.JsonXContent;
import org.opensearch.core.ParseField;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.DeprecationHandler;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.XContentParser;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.GeoShapeQueryBuilder;
import org.opensearch.index.query.InnerHitBuilder;
import org.opensearch.index.query.MatchAllQueryBuilder;
import org.opensearch.index.query.MoreLikeThisQueryBuilder;
import org.opensearch.index.query.NestedQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryBuilders;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.index.query.WrapperQueryBuilder;
import org.opensearch.index.query.functionscore.FunctionScoreQueryBuilder;
import org.opensearch.index.query.functionscore.ScoreFunctionBuilders;
import org.opensearch.indices.TermsLookup;
import org.opensearch.search.SearchModule;
import org.opensearch.search.aggregations.AggregationBuilders;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.collapse.CollapseBuilder;
import org.opensearch.search.fetch.subphase.FetchSourceContext;
import org.opensearch.search.fetch.subphase.highlight.HighlightBuilder;
import org.opensearch.search.rescore.QueryRescorerBuilder;
import org.opensearch.search.sort.NestedSortBuilder;
import org.opensearch.search.sort.SortBuilders;
import org.opensearch.search.sort.SortOrder;
import org.opensearch.search.suggest.SuggestBuilder;
import org.opensearch.search.suggest.SuggestBuilders;
import org.opensearch.test.OpenSearchTestCase;

import java.io.IOException;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

public class PluginIndexSearchCheckTests extends OpenSearchTestCase {

    /** The bodies that OpenSearch Dashboards sends to the six search APIs. */
    public void testTheDashboardsSearchesAreAccepted() throws IOException {
        for (String json : List.of(
                "{\"size\":10000,\"query\":{\"match_all\":{}}}",
                "{\"query\":{\"match_all\":{}}}",
                "{\"from\":0,\"size\":5000,\"query\":{\"nested\":{\"path\":\"rule\",\"query\":{\"terms\":{\"rule.category\":[\"windows\",\"dns\"]}}}}}",
                "{\"query\":{\"terms\":{\"_id\":[\"id-1\"]}}}",
                "{\"query\":{\"bool\":{\"must\":{\"query_string\":{\"query\":\"(source: Sigma and !(name: others*)) or (source: Custom)\"}}}}}"
        )) {
            assertEquals(json, Optional.empty(), PluginIndexSearchCheck.refusedPart(parse(json)));
        }
    }

    /** The sources that the plugin builds for its own calls to these actions, and the backend role filter it adds. */
    public void testThePluginsOwnSearchesAreAccepted() {
        List<SearchSourceBuilder> sources = List.of(
                new SearchSourceBuilder().size(9999).query(QueryBuilders.nestedQuery("detector",
                        QueryBuilders.boolQuery().must(QueryBuilders.matchQuery("detector.threat_intel_enabled", true)), ScoreMode.Avg)),
                new SearchSourceBuilder().seqNoAndPrimaryTerm(false).version(false).fetchSource(FetchSourceContext.FETCH_SOURCE)
                        .query(QueryBuilders.boolQuery().must(QueryBuilders.matchAllQuery())
                                .filter(QueryBuilders.boolQuery().should(QueryBuilders.boolQuery().must(QueryBuilders.matchQuery("monitor.owner", "security_analytics"))))),
                new SearchSourceBuilder().query(QueryBuilders.boolQuery()
                        .must(QueryBuilders.boolQuery().must(QueryBuilders.matchPhraseQuery("monitor.owner", "security_analytics")))
                        .must(QueryBuilders.boolQuery().must(QueryBuilders.matchPhraseQuery("monitor.monitor_type", "ti_doc_level_monitor")))),
                new SearchSourceBuilder().size(10000).fetchSource(new String[] { "detector.name" }, new String[0])
                        .query(QueryBuilders.nestedQuery("detector",
                                QueryBuilders.boolQuery().must(QueryBuilders.termQuery("detector.detector_type", "windows").caseInsensitive(true)), ScoreMode.None)),
                new SearchSourceBuilder().seqNoAndPrimaryTerm(true).version(true).sort("last_update_time", SortOrder.DESC)
                        .query(QueryBuilders.boolQuery().must(QueryBuilders.matchAllQuery())
                                .filter(QueryBuilders.nestedQuery("detector", QueryBuilders.termsQuery("detector.user.backend_roles.keyword", "role"), ScoreMode.Avg)))
        );
        for (SearchSourceBuilder source : sources) {
            assertEquals(source.toString(), Optional.empty(), PluginIndexSearchCheck.refusedPart(source));
        }
        assertEquals(Optional.empty(), PluginIndexSearchCheck.refusedPart((SearchSourceBuilder) null));
        assertEquals(Optional.empty(), PluginIndexSearchCheck.refusedPart((SearchRequest) null));
    }

    /** Each query that reads other documents while it is rewritten, at the top or inside an accepted query. */
    public void testQueriesThatReadOtherDocumentsAreRefused() {
        Map<String, QueryBuilder> refused = new LinkedHashMap<>();
        refused.put("terms query with a lookup", lookup());
        refused.put("query [more_like_this]", new MoreLikeThisQueryBuilder(new String[] { "field" }, null,
                new MoreLikeThisQueryBuilder.Item[] { new MoreLikeThisQueryBuilder.Item("other", "1") }));
        refused.put("query [geo_shape]", new GeoShapeQueryBuilder("shape", "shape-id").indexedShapeIndex("other"));
        refused.put("query [wrapper]", new WrapperQueryBuilder("{\"match_all\":{}}"));
        refused.put("query [function_score]", new FunctionScoreQueryBuilder(new MatchAllQueryBuilder(),
                new FunctionScoreQueryBuilder.FilterFunctionBuilder[] {
                        new FunctionScoreQueryBuilder.FilterFunctionBuilder(lookup(), ScoreFunctionBuilders.weightFactorFunction(2)) }));
        refused.put("nested query with inner hits", new NestedQueryBuilder("rule", new MatchAllQueryBuilder(), ScoreMode.Avg)
                .innerHit(new InnerHitBuilder().setHighlightBuilder(new HighlightBuilder().highlightQuery(lookup()))));
        refused.forEach((expected, query) -> {
            assertEquals(expected, Optional.of(expected), PluginIndexSearchCheck.refusedPart(new SearchSourceBuilder().query(query)));
            QueryBuilder wrapped = new NestedQueryBuilder("rule",
                    new BoolQueryBuilder().must(new MatchAllQueryBuilder()).filter(QueryBuilders.constantScoreQuery(query)), ScoreMode.Avg);
            assertEquals(expected, Optional.of(expected), PluginIndexSearchCheck.refusedPart(new SearchSourceBuilder().query(wrapped)));
        });
    }

    /** The request shapes from the probes, as JSON, including the ones that carry a query outside the query field. */
    public void testTheParsedRequestShapesAreRefused() throws IOException {
        String lookup = "{\"terms\":{\"detector.name\":{\"index\":\"other\",\"id\":\"1\",\"path\":\"name\"}}}";
        Map<String, String> refused = new LinkedHashMap<>();
        refused.put("{\"query\":{\"more_like_this\":{\"fields\":[\"name\"],\"like\":[{\"_index\":\"other\",\"_id\":\"1\"}]}}}",
                "query [more_like_this]");
        refused.put("{\"query\":{\"match_all\":{}},\"post_filter\":" + lookup + "}", "source field [post_filter]");
        refused.put("{\"aggs\":{\"f\":{\"filter\":" + lookup + "}}}", "source field [aggregations]");
        refused.put("{\"query\":{\"wrapper\":{\"query\":\"e30=\"}}}", "query [wrapper]");
        refused.put("{\"query\":{\"match_all\":{}},\"search_pipeline\":{\"request_processors\":[{\"filter_query\":{\"query\":"
                + lookup + "}}]}}", "source field [search_pipeline]");
        refused.put("{\"query\":{\"match_all\":{}},\"highlight\":{\"fields\":{\"name\":{}},\"highlight_query\":" + lookup + "}}",
                "source field [highlight]");
        for (Map.Entry<String, String> entry : refused.entrySet()) {
            assertEquals(entry.getKey(), Optional.of(entry.getValue()), PluginIndexSearchCheck.refusedPart(parse(entry.getKey())));
        }
    }

    /** Every part of a source that can carry a query, a script or a suggestion is refused as a field or a sort. */
    public void testEachPartOfASourceOutsideTheAllowlistIsRefused() {
        Map<String, SearchSourceBuilder> refused = new LinkedHashMap<>();
        refused.put("source field [post_filter]", new SearchSourceBuilder().postFilter(new MatchAllQueryBuilder()));
        refused.put("source field [aggregations]", new SearchSourceBuilder().aggregation(AggregationBuilders.terms("t").field("x")));
        refused.put("source field [rescore]", new SearchSourceBuilder().addRescorer(new QueryRescorerBuilder(new MatchAllQueryBuilder())));
        refused.put("source field [highlight]", new SearchSourceBuilder().highlighter(new HighlightBuilder().field("x")));
        refused.put("source field [collapse]", new SearchSourceBuilder().collapse(new CollapseBuilder("x")));
        refused.put("source field [suggest]", new SearchSourceBuilder().suggest(
                new SuggestBuilder().addSuggestion("s", SuggestBuilders.termSuggestion("x").text("y"))));
        refused.put("source field [script_fields]", new SearchSourceBuilder().scriptField("s", new org.opensearch.script.Script("1")));
        refused.put("source field [stored_fields]", new SearchSourceBuilder().storedField("x"));
        refused.put("source field [docvalue_fields]", new SearchSourceBuilder().docValueField("x"));
        refused.put("source field [search_after]", new SearchSourceBuilder().searchAfter(new Object[] { 1 }));
        refused.put("source field [explain]", new SearchSourceBuilder().explain(true));
        refused.put("source field [profile]", new SearchSourceBuilder().profile(true));
        refused.put("sort [_script]", new SearchSourceBuilder().sort(SortBuilders.scriptSort(
                new org.opensearch.script.Script("1"), org.opensearch.search.sort.ScriptSortBuilder.ScriptSortType.NUMBER)));
        refused.put("sort [field_sort]", new SearchSourceBuilder().sort(
                SortBuilders.fieldSort("x").setNestedSort(new NestedSortBuilder("a").setFilter(lookup()))));
        refused.forEach((expected, source) -> assertEquals(expected, Optional.of(expected), PluginIndexSearchCheck.refusedPart(source)));
    }

    public void testANamedSearchPipelineIsRefused() {
        SearchRequest request = new SearchRequest().source(new SearchSourceBuilder().query(new MatchAllQueryBuilder())).pipeline("p");
        assertEquals(Optional.of("search pipeline [p]"), PluginIndexSearchCheck.refusedPart(request));
    }

    public void testTheRefusalIsABadRequestThatNamesThePartAndTheSearch() {
        SearchRequest request = new SearchRequest().source(new SearchSourceBuilder().query(lookup()));
        var refusal = PluginIndexSearchCheck.refusal(request, "detector").orElseThrow();
        assertEquals(RestStatus.BAD_REQUEST, refusal.status());
        assertTrue(refusal.getMessage(), refusal.getMessage().startsWith("terms query with a lookup is not accepted in detector search"));
        assertTrue(PluginIndexSearchCheck.refusal(new SearchSourceBuilder().query(new MatchAllQueryBuilder()), "rule").isEmpty());
    }

    /**
     * Pins the keys that the search source declares. The check reads the serialized source, so an option added by a
     * core upgrade fails here and is reviewed for whether it can carry a query or read other documents.
     */
    public void testTheSourceKeysAreTheReviewedOnes() throws IllegalAccessException {
        Set<String> keys = new TreeSet<>();
        for (Field field : SearchSourceBuilder.class.getFields()) {
            if (Modifier.isStatic(field.getModifiers()) && field.getType() == ParseField.class) {
                keys.add(((ParseField) field.get(null)).getPreferredName());
            }
        }
        assertEquals(new TreeSet<>(List.of(
                "_source", "aggregations", "aggs", "collapse", "derived", "docvalue_fields", "explain", "ext", "fields", "from",
                "highlight", "ignore_failure", "include_named_queries_score", "indices_boost", "min_score", "pit", "post_filter",
                "profile", "query", "rescore", "script", "script_fields", "search_after", "search_pipeline", "seq_no_primary_term",
                "size", "slice", "sort", "stats", "stored_fields", "suggest", "terminate_after", "timeout", "track_scores",
                "track_total_hits", "verbose_pipeline", "version"
        )), keys);
        assertTrue(keys.containsAll(PluginIndexSearchCheck.ACCEPTED_FIELDS));
    }

    private static TermsQueryBuilder lookup() {
        return new TermsQueryBuilder("field", new TermsLookup("other", "1", "path"));
    }

    private static SearchSourceBuilder parse(String json) throws IOException {
        NamedXContentRegistry registry = new NamedXContentRegistry(new SearchModule(Settings.EMPTY, List.of()).getNamedXContents());
        try (XContentParser parser = JsonXContent.jsonXContent.createParser(registry, DeprecationHandler.THROW_UNSUPPORTED_OPERATION, json)) {
            return SearchSourceBuilder.fromXContent(parser);
        }
    }
}
