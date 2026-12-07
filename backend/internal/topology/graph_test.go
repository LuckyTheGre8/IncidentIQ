package topology_test

import (
	"errors"
	"testing"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/topology"
	"github.com/google/uuid"
)

func TestTopologyGraphProvenanceCycleSafetyAndNeighborhood(t *testing.T) {
	orgID := uuid.New()
	svcAPI := services.Service{ID: uuid.New(), OrganizationID: orgID, Slug: "checkout-api", Name: "Checkout API", Environment: "demo", Tier: "critical"}
	svcOrd := services.Service{ID: uuid.New(), OrganizationID: orgID, Slug: "orders-service", Name: "Orders Service", Environment: "demo", Tier: "high"}
	svcDB := services.Service{ID: uuid.New(), OrganizationID: orgID, Slug: "orders-db", Name: "Orders DB", Environment: "demo", Tier: "critical"}
	svcStaging := services.Service{ID: uuid.New(), OrganizationID: orgID, Slug: "checkout-api", Name: "Checkout Staging", Environment: "staging", Tier: "standard"}

	now := time.Now().UTC()
	deps := []services.Dependency{
		{ID: uuid.New(), OrganizationID: orgID, SourceServiceID: svcAPI.ID, TargetServiceID: svcOrd.ID, Environment: "demo", Provenance: services.ProvenanceDeclared, CreatedAt: now},
		{ID: uuid.New(), OrganizationID: orgID, SourceServiceID: svcAPI.ID, TargetServiceID: svcOrd.ID, Environment: "demo", Provenance: services.ProvenanceObserved, CreatedAt: now},
		{ID: uuid.New(), OrganizationID: orgID, SourceServiceID: svcOrd.ID, TargetServiceID: svcDB.ID, Environment: "demo", Provenance: services.ProvenanceObserved, CreatedAt: now},
		// Cycle edge orders-db -> orders-service (observed) to test cycle safety.
		{ID: uuid.New(), OrganizationID: orgID, SourceServiceID: svcDB.ID, TargetServiceID: svcOrd.ID, Environment: "demo", Provenance: services.ProvenanceObserved, CreatedAt: now},
		// Staging edge excluded when filtering to demo.
		{ID: uuid.New(), OrganizationID: orgID, SourceServiceID: svcStaging.ID, TargetServiceID: svcOrd.ID, Environment: "staging", Provenance: services.ProvenanceDeclared, CreatedAt: now},
	}

	graph := topology.BuildGraphFromData(orgID, "demo", []services.Service{svcDB, svcOrd, svcAPI, svcStaging}, deps)
	if len(graph.Nodes) != 3 {
		t.Fatalf("expected 3 demo nodes, got %d", len(graph.Nodes))
	}
	if len(graph.Edges) != 4 {
		t.Fatalf("expected 4 demo edges (including separate declared+observed provenances), got %d", len(graph.Edges))
	}
	if graph.Nodes[0].Slug != "checkout-api" || graph.Nodes[1].Slug != "orders-db" || graph.Nodes[2].Slug != "orders-service" {
		t.Fatalf("expected deterministic alphabetical node ordering, got %+v", graph.Nodes)
	}

	hood, err := topology.ComputeNeighborhood(graph, svcOrd.ID, 2)
	if err != nil {
		t.Fatalf("ComputeNeighborhood: %v", err)
	}
	if len(hood.Downstream) != 1 || hood.Downstream[0].Node.ServiceID != svcDB.ID {
		t.Fatalf("expected orders-db downstream of orders-service, got %+v", hood.Downstream)
	}
	if len(hood.Upstream) != 2 {
		t.Fatalf("expected 2 upstream nodes (checkout-api and cycle orders-db), got %+v", hood.Upstream)
	}
	for _, up := range hood.Upstream {
		if up.Node.ServiceID == svcAPI.ID {
			if len(up.Provenances) != 2 || up.Provenances[0] != "declared" || up.Provenances[1] != "observed" {
				t.Fatalf("expected both declared and observed provenance retained, got %v", up.Provenances)
			}
		}
	}

	// Missing service fails cleanly.
	if _, err := topology.ComputeNeighborhood(graph, svcStaging.ID, 2); !errors.Is(err, topology.ErrServiceNotInGraph) {
		t.Fatalf("expected ErrServiceNotInGraph for staging node filtered out, got %v", err)
	}
}
