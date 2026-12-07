package topology

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/database"
	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/services"
	"github.com/google/uuid"
)

const (
	defaultMaxDepth = 2
	maxAllowedDepth = 3
)

// ErrServiceNotInGraph indicates the requested root service is absent from the scoped topology graph.
var ErrServiceNotInGraph = errors.New("service not found in topology scope")

// Node represents a monitored service vertex in a tenant's topology graph.
type Node struct {
	ServiceID   uuid.UUID `json:"service_id"`
	Slug        string    `json:"slug"`
	Name        string    `json:"name"`
	Environment string    `json:"environment"`
	Tier        string    `json:"tier"`
	OwnerTeam   string    `json:"owner_team"`
}

// Edge represents a directed dependency (source calls target) preserving declared vs observed provenance.
type Edge struct {
	ID              uuid.UUID `json:"id"`
	SourceServiceID uuid.UUID `json:"source_service_id"`
	SourceSlug      string    `json:"source_slug"`
	TargetServiceID uuid.UUID `json:"target_service_id"`
	TargetSlug      string    `json:"target_slug"`
	Environment     string    `json:"environment"`
	Provenance      string    `json:"provenance"`
	CreatedAt       time.Time `json:"created_at"`
}

// Graph models a deterministic, tenant-scoped service dependency graph.
type Graph struct {
	OrganizationID uuid.UUID `json:"organization_id"`
	Environment    string    `json:"environment,omitempty"`
	Nodes          []Node    `json:"nodes"`
	Edges          []Edge    `json:"edges"`
}

// Neighbor describes an upstream caller or downstream dependency reachable within bounded hops.
type Neighbor struct {
	Node        Node     `json:"node"`
	Distance    int      `json:"distance"`
	Provenances []string `json:"provenances"`
}

// Neighborhood summarizes upstream and downstream impact neighbors around RootServiceID.
type Neighborhood struct {
	RootServiceID uuid.UUID  `json:"root_service_id"`
	Environment   string     `json:"environment,omitempty"`
	MaxDepth      int        `json:"max_depth"`
	Upstream      []Neighbor `json:"upstream"`
	Downstream    []Neighbor `json:"downstream"`
}

// Builder builds and queries tenant-scoped service dependency graphs from declared and observed edges.
type Builder struct {
	svcs *services.Repository
}

// NewBuilder constructs a topology Builder backed by services.Repository.
func NewBuilder(svcs *services.Repository) *Builder {
	return &Builder{svcs: svcs}
}

// BuildGraph loads services and dependency edges strictly within orgID (and optional environment).
func (b *Builder) BuildGraph(ctx context.Context, orgID uuid.UUID, env string) (Graph, error) {
	if b == nil || b.svcs == nil {
		return Graph{}, errors.New("services repository unavailable")
	}
	normEnv := strings.ToLower(strings.TrimSpace(env))
	svcs, err := b.svcs.ListServicesByEnvironment(ctx, orgID, normEnv, 200, 0)
	if err != nil {
		return Graph{}, err
	}
	deps, err := b.svcs.ListDependenciesByEnvironment(ctx, orgID, normEnv)
	if err != nil {
		return Graph{}, err
	}
	return BuildGraphFromData(orgID, normEnv, svcs, deps), nil
}

// GetNeighborhood queries bounded upstream callers and downstream dependencies around rootServiceID.
func (b *Builder) GetNeighborhood(ctx context.Context, orgID, rootServiceID uuid.UUID, env string, maxDepth int) (Graph, Neighborhood, error) {
	graph, err := b.BuildGraph(ctx, orgID, env)
	if err != nil {
		return Graph{}, Neighborhood{}, err
	}
	hood, err := ComputeNeighborhood(graph, rootServiceID, maxDepth)
	if err != nil {
		return Graph{}, Neighborhood{}, err
	}
	return graph, hood, nil
}

// RecordObservedDependency records an observed runtime dependency edge between two registered
// services in the same organization and environment idempotently.
func (b *Builder) RecordObservedDependency(ctx context.Context, orgID, sourceServiceID, targetServiceID uuid.UUID, env string) (services.Dependency, bool, error) {
	if b == nil || b.svcs == nil {
		return services.Dependency{}, false, errors.New("services repository unavailable")
	}
	return b.svcs.AddDependencyIdempotent(ctx, orgID, sourceServiceID, targetServiceID, env, services.ProvenanceObserved)
}

// BuildGraphFromData deterministically assembles nodes and edges retaining edge provenance.
func BuildGraphFromData(orgID uuid.UUID, env string, svcs []services.Service, deps []services.Dependency) Graph {
	nodeMap := make(map[uuid.UUID]Node, len(svcs))
	nodes := make([]Node, 0, len(svcs))
	for _, s := range svcs {
		if env != "" && s.Environment != env {
			continue
		}
		n := Node{
			ServiceID:   s.ID,
			Slug:        s.Slug,
			Name:        s.Name,
			Environment: s.Environment,
			Tier:        s.Tier,
			OwnerTeam:   s.OwnerTeam,
		}
		nodeMap[s.ID] = n
		nodes = append(nodes, n)
	}

	sort.Slice(nodes, func(i, j int) bool {
		if nodes[i].Environment != nodes[j].Environment {
			return nodes[i].Environment < nodes[j].Environment
		}
		if nodes[i].Slug != nodes[j].Slug {
			return nodes[i].Slug < nodes[j].Slug
		}
		return nodes[i].ServiceID.String() < nodes[j].ServiceID.String()
	})

	edges := make([]Edge, 0, len(deps))
	for _, d := range deps {
		if env != "" && d.Environment != env {
			continue
		}
		src, okSrc := nodeMap[d.SourceServiceID]
		tgt, okTgt := nodeMap[d.TargetServiceID]
		if !okSrc || !okTgt {
			continue
		}
		edges = append(edges, Edge{
			ID:              d.ID,
			SourceServiceID: d.SourceServiceID,
			SourceSlug:      src.Slug,
			TargetServiceID: d.TargetServiceID,
			TargetSlug:      tgt.Slug,
			Environment:     d.Environment,
			Provenance:      d.Provenance,
			CreatedAt:       d.CreatedAt,
		})
	}

	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Environment != edges[j].Environment {
			return edges[i].Environment < edges[j].Environment
		}
		if edges[i].SourceSlug != edges[j].SourceSlug {
			return edges[i].SourceSlug < edges[j].SourceSlug
		}
		if edges[i].TargetSlug != edges[j].TargetSlug {
			return edges[i].TargetSlug < edges[j].TargetSlug
		}
		if edges[i].Provenance != edges[j].Provenance {
			return edges[i].Provenance < edges[j].Provenance
		}
		return edges[i].ID.String() < edges[j].ID.String()
	})

	return Graph{
		OrganizationID: orgID,
		Environment:    env,
		Nodes:          nodes,
		Edges:          edges,
	}
}

// ComputeNeighborhood performs a bounded, cycle-safe BFS from rootServiceID along upstream
// callers and downstream dependencies.
func ComputeNeighborhood(graph Graph, rootServiceID uuid.UUID, maxDepth int) (Neighborhood, error) {
	if maxDepth <= 0 {
		maxDepth = defaultMaxDepth
	}
	if maxDepth > maxAllowedDepth {
		maxDepth = maxAllowedDepth
	}

	nodeMap := make(map[uuid.UUID]Node, len(graph.Nodes))
	for _, n := range graph.Nodes {
		nodeMap[n.ServiceID] = n
	}
	if _, ok := nodeMap[rootServiceID]; !ok {
		return Neighborhood{}, fmt.Errorf("%w: %s", ErrServiceNotInGraph, database.ErrNotFound)
	}

	downstreamAdj := make(map[uuid.UUID][]Edge)
	upstreamAdj := make(map[uuid.UUID][]Edge)
	for _, e := range graph.Edges {
		downstreamAdj[e.SourceServiceID] = append(downstreamAdj[e.SourceServiceID], e)
		upstreamAdj[e.TargetServiceID] = append(upstreamAdj[e.TargetServiceID], e)
	}

	return Neighborhood{
		RootServiceID: rootServiceID,
		Environment:   graph.Environment,
		MaxDepth:      maxDepth,
		Upstream:      traverseDirection(rootServiceID, maxDepth, nodeMap, upstreamAdj, true),
		Downstream:    traverseDirection(rootServiceID, maxDepth, nodeMap, downstreamAdj, false),
	}, nil
}

func traverseDirection(
	root uuid.UUID,
	maxDepth int,
	nodeMap map[uuid.UUID]Node,
	adj map[uuid.UUID][]Edge,
	reverse bool,
) []Neighbor {
	type queueItem struct {
		id       uuid.UUID
		distance int
	}

	dist := map[uuid.UUID]int{root: 0}
	provSets := make(map[uuid.UUID]map[string]struct{})
	queue := []queueItem{{id: root, distance: 0}}

	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur.distance >= maxDepth {
			continue
		}

		for _, e := range adj[cur.id] {
			nextID := e.TargetServiceID
			if reverse {
				nextID = e.SourceServiceID
			}
			if nextID == root {
				continue
			}

			nextDist := cur.distance + 1
			prevDist, seen := dist[nextID]
			if !seen || nextDist < prevDist {
				dist[nextID] = nextDist
				queue = append(queue, queueItem{id: nextID, distance: nextDist})
			}

			if provSets[nextID] == nil {
				provSets[nextID] = make(map[string]struct{})
			}
			provSets[nextID][e.Provenance] = struct{}{}
		}
	}

	out := make([]Neighbor, 0, len(dist))
	for id, d := range dist {
		if id == root {
			continue
		}
		provs := make([]string, 0, len(provSets[id]))
		for p := range provSets[id] {
			provs = append(provs, p)
		}
		sort.Strings(provs)
		out = append(out, Neighbor{
			Node:        nodeMap[id],
			Distance:    d,
			Provenances: provs,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Distance != out[j].Distance {
			return out[i].Distance < out[j].Distance
		}
		if out[i].Node.Slug != out[j].Node.Slug {
			return out[i].Node.Slug < out[j].Node.Slug
		}
		return out[i].Node.ServiceID.String() < out[j].Node.ServiceID.String()
	})

	return out
}
