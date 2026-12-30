/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.correlation;

import org.apache.lucene.search.TotalHits;
import org.opensearch.action.search.MultiSearchRequest;
import org.opensearch.action.search.SearchRequest;
import org.opensearch.action.search.SearchResponse;
import org.opensearch.common.unit.TimeValue;
import org.opensearch.common.xcontent.XContentFactory;
import org.opensearch.commons.alerting.action.PublishFindingsRequest;
import org.opensearch.commons.alerting.model.Finding;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.bytes.BytesReference;
import org.opensearch.core.xcontent.NamedXContentRegistry;
import org.opensearch.core.xcontent.ToXContent;
import org.opensearch.index.query.BoolQueryBuilder;
import org.opensearch.index.query.QueryStringQueryBuilder;
import org.opensearch.search.DocValueFormat;
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.search.builder.SearchSourceBuilder;
import org.opensearch.securityanalytics.model.CorrelationQuery;
import org.opensearch.securityanalytics.model.CorrelationRule;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.transport.TransportCorrelateFindingAction.AsyncCorrelateFindingAction;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Tests that every correlation rule of a log type is evaluated, however many there are. */
public class JoinEngineRuleLookupTests extends OpenSearchTestCase {

    private static final String LOG_TYPE = "network";

    /** The rules index: rules by sequence number, in the order in which they were last written. */
    private final TreeMap<Long, CorrelationRule> rulesIndex = new TreeMap<>();
    private final List<String> evaluatedQueries = new ArrayList<>();
    private final AsyncCorrelateFindingAction action = mock(AsyncCorrelateFindingAction.class);
    private final Finding finding = new Finding("finding", List.of("doc"), List.of("doc"), "monitor", "monitor", "vpc_flow", List.of(),
            Instant.now(), "execution");
    private Runnable afterFirstSearch = () -> {};
    private boolean failAfterFirstSearch = false;
    private boolean timeOutAfterFirstSearch = false;
    private int searches = 0;

    public void testEveryRuleIsEvaluated() throws IOException {
        for (int noOfRules : new int[] { 0, 10, 11, 1000, 1001, 2345 }) {
            rulesIndex.clear();
            evaluatedQueries.clear();
            IntStream.range(0, noOfRules).forEach(i -> writeRule("rule-" + i, "field:" + i));

            correlate();

            assertEquals(IntStream.range(0, noOfRules).mapToObj(i -> "field:" + i).collect(Collectors.toList()), evaluatedQueries);
        }
    }

    public void testRuleUpdatedDuringTheLookupIsEvaluatedOnce() throws IOException {
        IntStream.range(0, 2345).forEach(i -> writeRule("rule-" + i, "field:" + i));
        afterFirstSearch = () -> {
            rulesIndex.remove(0L);
            writeRule("rule-0", "field:updated");
        };

        correlate();

        assertEquals(2345, evaluatedQueries.size());
        assertTrue(evaluatedQueries.contains("field:updated"));
        assertFalse(evaluatedQueries.contains("field:0"));
    }

    public void testFailedLookupStillRecordsTheFinding() throws IOException {
        IntStream.range(0, 2345).forEach(i -> writeRule("rule-" + i, "field:" + i));
        failAfterFirstSearch = true;

        correlate();

        assertEquals(List.of(), evaluatedQueries);
        verify(action).getTimestampFeature(LOG_TYPE, null, finding, List.of());
        verify(action, never()).onFailures(any());
    }

    public void testTimedOutLookupStillRecordsTheFinding() throws IOException {
        IntStream.range(0, 2345).forEach(i -> writeRule("rule-" + i, "field:" + i));
        timeOutAfterFirstSearch = true;

        correlate();

        assertEquals(List.of(), evaluatedQueries);
        verify(action).getTimestampFeature(LOG_TYPE, null, finding, List.of());
        verify(action, never()).onFailures(any());
    }

    private void writeRule(String id, String query) {
        long seqNo = rulesIndex.isEmpty() ? 0L : rulesIndex.lastKey() + 1;
        rulesIndex.put(seqNo, new CorrelationRule(id, 1L, id, List.of(new CorrelationQuery("vpc_flow", query, LOG_TYPE, null)), 300000L, null));
    }

    private void correlate() throws IOException {
        searches = 0;
        Client client = mock(Client.class);
        doAnswer(invocation -> {
            SearchRequest request = invocation.getArgument(0);
            ActionListener<SearchResponse> listener = invocation.getArgument(1);
            if (++searches > 1 && failAfterFirstSearch) {
                listener.onFailure(new IllegalStateException("failed search"));
                return null;
            }
            SearchResponse response = searchRules(request.source());
            when(response.isTimedOut()).thenReturn(searches > 1 && timeOutAfterFirstSearch);
            if (searches == 1) {
                afterFirstSearch.run();
            }
            listener.onResponse(response);
            return null;
        }).when(client).search(any(), any());
        doAnswer(invocation -> {
            MultiSearchRequest request = invocation.getArgument(0);
            for (SearchRequest ruleSearch : request.requests()) {
                BoolQueryBuilder query = (BoolQueryBuilder) ruleSearch.source().query();
                evaluatedQueries.add(((QueryStringQueryBuilder) query.must().get(0)).queryString());
            }
            return null;
        }).when(client).multiSearch(any(), any());

        Detector detector = mock(Detector.class);
        when(detector.getDetectorType()).thenReturn(LOG_TYPE);
        when(detector.getInputs()).thenReturn(List.of(new DetectorInput("", List.of("vpc_flow"), List.of(), List.of())));
        new JoinEngine(client, new PublishFindingsRequest("monitor", finding), NamedXContentRegistry.EMPTY, 300000L,
                TimeValue.timeValueSeconds(10), action, null, false, null, null, null).onSearchDetectorResponse(detector, finding);
    }

    /** Answers a search of the rules index as OpenSearch does: 10 hits unless a size is set, after the given sort value. */
    private SearchResponse searchRules(SearchSourceBuilder source) throws IOException {
        int size = source.size() == -1 ? 10 : source.size();
        long after = source.searchAfter() == null ? -1L : ((Number) source.searchAfter()[0]).longValue();
        List<SearchHit> hits = new ArrayList<>();
        for (Map.Entry<Long, CorrelationRule> entry : rulesIndex.tailMap(after, false).entrySet()) {
            if (hits.size() == size) {
                break;
            }
            CorrelationRule rule = entry.getValue();
            SearchHit hit = new SearchHit(hits.size(), rule.getId(), Map.of(), Map.of());
            hit.sourceRef(BytesReference.bytes(rule.toXContent(XContentFactory.jsonBuilder(), ToXContent.EMPTY_PARAMS)));
            hit.sortValues(new Object[] { entry.getKey() }, new DocValueFormat[] { DocValueFormat.RAW });
            hits.add(hit);
        }
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(new SearchHits(hits.toArray(new SearchHit[0]),
                new TotalHits(rulesIndex.size(), TotalHits.Relation.EQUAL_TO), Float.NaN));
        return response;
    }
}
