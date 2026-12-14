/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */
package org.opensearch.securityanalytics.correlation;

import org.apache.lucene.search.TotalHits;
import org.opensearch.action.search.MultiSearchRequest;
import org.opensearch.action.search.MultiSearchResponse;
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
import org.opensearch.search.SearchHit;
import org.opensearch.search.SearchHits;
import org.opensearch.securityanalytics.model.Detector;
import org.opensearch.securityanalytics.model.DetectorInput;
import org.opensearch.securityanalytics.transport.TransportCorrelateFindingAction.AsyncCorrelateFindingAction;
import org.opensearch.test.OpenSearchTestCase;
import org.opensearch.transport.client.Client;

import java.io.IOException;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.opensearch.securityanalytics.TestHelpers.randomCorrelationRule;

public class JoinEngineTests extends OpenSearchTestCase {

    public void testFailedSearchDoesNotShiftMatchingRule() throws IOException {
        Client client = mock(Client.class);
        Detector detector = mock(Detector.class);
        when(detector.getDetectorType()).thenReturn("network");
        when(detector.getInputs()).thenReturn(List.of(new DetectorInput("network", List.of("vpc_flow1"), List.of(), List.of())));
        Finding finding = new Finding("finding", List.of("doc"), List.of("doc"), "monitor", "monitor",
                "vpc_flow1", List.of(), Instant.now(), "execution");
        AsyncCorrelateFindingAction action = mock(AsyncCorrelateFindingAction.class);
        JoinEngine engine = new JoinEngine(client, new PublishFindingsRequest("monitor", finding), NamedXContentRegistry.EMPTY,
                300000L, TimeValue.timeValueSeconds(10), action, null, false, null, null, null);

        SearchResponse rules = response(ruleHit("failed"), ruleHit("matched"));
        doAnswer(invocation -> {
            ActionListener<SearchResponse> listener = invocation.getArgument(1);
            listener.onResponse(rules);
            return null;
        }).when(client).search(any(SearchRequest.class), any());

        doAnswer(invocation -> {
            ActionListener<MultiSearchResponse> listener = invocation.getArgument(1);
            listener.onResponse(new MultiSearchResponse(new MultiSearchResponse.Item[] {
                    new MultiSearchResponse.Item(null, new IllegalStateException("failed search")),
                    new MultiSearchResponse.Item(response(new SearchHit(0)), null)
            }, 1));
            return null;
        }).doAnswer(invocation -> {
            MultiSearchRequest request = invocation.getArgument(0);
            ActionListener<MultiSearchResponse> listener = invocation.getArgument(1);
            MultiSearchResponse.Item[] items = new MultiSearchResponse.Item[request.requests().size()];
            Arrays.fill(items, new MultiSearchResponse.Item(response(), null));
            listener.onResponse(new MultiSearchResponse(items, 1));
            return null;
        }).when(client).multiSearch(any(MultiSearchRequest.class), any());

        engine.onSearchDetectorResponse(detector, finding);
        verify(action).initCorrelationIndex("network", Map.of(), List.of("matched"));
    }

    private SearchHit ruleHit(String id) throws IOException {
        SearchHit hit = new SearchHit(0, id, Map.of(), Map.of());
        return hit.sourceRef(BytesReference.bytes(randomCorrelationRule(id).toXContent(XContentFactory.jsonBuilder(), ToXContent.EMPTY_PARAMS)));
    }

    private SearchResponse response(SearchHit... hits) {
        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(new SearchHits(hits, new TotalHits(hits.length, TotalHits.Relation.EQUAL_TO), 1f));
        return response;
    }
}
