/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.transport;

import org.opensearch.OpenSearchStatusException;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.common.xcontent.XContentHelper;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.core.xcontent.MediaTypeRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.core.xcontent.XContentBuilder;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.ConstantScoreQueryBuilder;
import org.opensearch.index.query.DisMaxQueryBuilder;
import org.opensearch.index.query.ExistsQueryBuilder;
import org.opensearch.index.query.IdsQueryBuilder;
import org.opensearch.index.query.MatchAllQueryBuilder;
import org.opensearch.index.query.MatchNoneQueryBuilder;
import org.opensearch.index.query.MatchPhrasePrefixQueryBuilder;
import org.opensearch.index.query.MatchPhraseQueryBuilder;
import org.opensearch.index.query.MatchQueryBuilder;
import org.opensearch.index.query.MultiMatchQueryBuilder;
import org.opensearch.index.query.NestedQueryBuilder;
import org.opensearch.index.query.PrefixQueryBuilder;
import org.opensearch.index.query.QueryBuilder;
import org.opensearch.index.query.QueryStringQueryBuilder;
import org.opensearch.index.query.RangeQueryBuilder;
import org.opensearch.index.query.SimpleQueryStringBuilder;
import org.opensearch.index.query.TermQueryBuilder;
import org.opensearch.index.query.TermsQueryBuilder;
import org.opensearch.index.query.WildcardQueryBuilder;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.search.sort.FieldSortBuilder;
import org.opensearch.search.sort.ScoreSortBuilder;
import org.opensearch.search.sort.SortBuilder;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

/**
 * Accepts only the parts of a search request that the search APIs over this plugin's own indices need, and names the
 * first part it refuses. These searches run with the plugin's permissions, so an allowlist keeps new query types,
 * queries from other plugins and search pipelines from running with those permissions.
 */
public final class PluginIndexSearchCheck {

    /** Queries without children. Matched by exact class, so a subclass from another plugin is not accepted. */
    private static final Set<Class<? extends QueryBuilder>> LEAF_QUERIES = Set.of(
            MatchAllQueryBuilder.class,
            MatchNoneQueryBuilder.class,
            MatchQueryBuilder.class,
            MatchPhraseQueryBuilder.class,
            MatchPhrasePrefixQueryBuilder.class,
            MultiMatchQueryBuilder.class,
            TermQueryBuilder.class,
            RangeQueryBuilder.class,
            ExistsQueryBuilder.class,
            IdsQueryBuilder.class,
            PrefixQueryBuilder.class,
            WildcardQueryBuilder.class,
            QueryStringQueryBuilder.class,
            SimpleQueryStringBuilder.class
    );

    /** Top-level source fields that are accepted, as the source writes them. */
    static final Set<String> ACCEPTED_FIELDS = Set.of(
            "query", "from", "size", "sort", "_source", "track_total_hits", "timeout", "version", "seq_no_primary_term"
    );

    private PluginIndexSearchCheck() {}

    /**
     * Builds the failure for a search request that has a refused part.
     *
     * @param request the search request; null is accepted
     * @param searchName the search API, as it appears in the message, for example "detector"
     * @return a bad request failure that names the refused part, or empty when the whole request is accepted
     */
    public static Optional<OpenSearchStatusException> refusal(SearchRequest request, String searchName) {
        return refusedPart(request).map(part -> failure(part, searchName));
    }

    /**
     * Builds the failure for a search source that has a refused part.
     *
     * @param source the search source; null is accepted
     * @param searchName the search API, as it appears in the message, for example "detector"
     * @return a bad request failure that names the refused part, or empty when the whole source is accepted
     */
    public static Optional<OpenSearchStatusException> refusal(SearchSourceBuilder source, String searchName) {
        return refusedPart(source).map(part -> failure(part, searchName));
    }

    private static OpenSearchStatusException failure(String part, String searchName) {
        return new OpenSearchStatusException(
                part + " is not accepted in " + searchName + " search; accepted source fields are "
                        + String.join(", ", new TreeSet<>(ACCEPTED_FIELDS)) + ", with core match, term, range and compound queries",
                RestStatus.BAD_REQUEST
        );
    }

    /**
     * Checks a search request against the allowlist.
     *
     * @param request the search request; null is accepted
     * @return the name of the first refused part, or empty when the whole request is accepted
     */
    public static Optional<String> refusedPart(SearchRequest request) {
        if (request == null) {
            return Optional.empty();
        }
        if (request.pipeline() != null) {
            return Optional.of("search pipeline [" + request.pipeline() + "]");
        }
        return refusedPart(request.source());
    }

    /**
     * Checks a search source against the allowlist.
     *
     * @param source the search source; null is accepted
     * @return the name of the first refused part, or empty when the whole source is accepted
     */
    public static Optional<String> refusedPart(SearchSourceBuilder source) {
        if (source == null) {
            return Optional.empty();
        }
        Optional<String> refusedField = refusedField(source);
        if (refusedField.isPresent()) {
            return refusedField;
        }
        if (source.sorts() != null) {
            for (SortBuilder<?> sort : source.sorts()) {
                if (isAcceptedSort(sort) == false) {
                    return Optional.of("sort [" + sort.getWriteableName() + "]");
                }
            }
        }
        return source.query() == null ? Optional.empty() : refusedQuery(source.query());
    }

    /**
     * Names the first top-level field outside the allowlist. The source is read back from its own XContent, which
     * writes every part that is set, so a field added to the source later is refused until it is reviewed here.
     */
    private static Optional<String> refusedField(SearchSourceBuilder source) {
        Map<String, Object> fields;
        try (XContentBuilder builder = XContentFactory.jsonBuilder()) {
            source.toXContent(builder, ToXContent.EMPTY_PARAMS);
            fields = XContentHelper.convertToMap(BytesReference.bytes(builder), false, MediaTypeRegistry.JSON).v2();
        } catch (IOException | RuntimeException e) {
            return Optional.of("a source that cannot be read back");
        }
        return new TreeSet<>(fields.keySet()).stream()
                .filter(field -> ACCEPTED_FIELDS.contains(field) == false)
                .findFirst()
                .map(field -> "source field [" + field + "]");
    }

    private static boolean isAcceptedSort(SortBuilder<?> sort) {
        if (sort.getClass() == ScoreSortBuilder.class) {
            return true;
        }
        if (sort.getClass() != FieldSortBuilder.class) {
            return false;
        }
        FieldSortBuilder fieldSort = (FieldSortBuilder) sort;
        // A nested sort carries its own filter query.
        @SuppressWarnings("deprecation")
        boolean hasNestedFilter = fieldSort.getNestedFilter() != null || fieldSort.getNestedPath() != null;
        return fieldSort.getNestedSort() == null && hasNestedFilter == false;
    }

    private static Optional<String> refusedQuery(QueryBuilder query) {
        Class<?> type = query.getClass();
        if (LEAF_QUERIES.contains(type)) {
            return Optional.empty();
        }
        if (type == TermsQueryBuilder.class) {
            return ((TermsQueryBuilder) query).termsLookup() == null ? Optional.empty() : Optional.of("terms query with a lookup");
        }
        if (type == BoolQueryBuilder.class) {
            BoolQueryBuilder bool = (BoolQueryBuilder) query;
            return firstRefused(List.of(bool.must(), bool.should(), bool.mustNot(), bool.filter()));
        }
        if (type == ConstantScoreQueryBuilder.class) {
            return refusedQuery(((ConstantScoreQueryBuilder) query).innerQuery());
        }
        if (type == DisMaxQueryBuilder.class) {
            return firstRefused(List.of(((DisMaxQueryBuilder) query).innerQueries()));
        }
        if (type == NestedQueryBuilder.class) {
            NestedQueryBuilder nested = (NestedQueryBuilder) query;
            // Inner hits carry their own sorts, highlights and script fields.
            return nested.innerHit() == null ? refusedQuery(nested.query()) : Optional.of("nested query with inner hits");
        }
        return Optional.of("query [" + query.getName() + "]");
    }

    private static Optional<String> firstRefused(List<List<QueryBuilder>> clauseLists) {
        for (List<QueryBuilder> clauses : clauseLists) {
            for (QueryBuilder clause : clauses) {
                Optional<String> refused = refusedQuery(clause);
                if (refused.isPresent()) {
                    return refused;
                }
            }
        }
        return Optional.empty();
    }
}
