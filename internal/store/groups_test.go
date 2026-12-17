package store

import (
	"context"
	"testing"
	"time"
)

func TestGroupsCRUDAndDeviceDetach(t *testing.T) {
	ctx := context.Background()
	s := testStore(t)
	g, err := s.Groups.Create(ctx, "Kids", "kid")
	if err != nil || g.ID == 0 || g.Name != "Kids" {
		t.Fatalf("Create = %+v %v", g, err)
	}
	if _, err := s.Groups.Create(ctx, "Kids", ""); err == nil {
		t.Fatal("duplicate group name must fail")
	}
	if err := s.Groups.Update(ctx, g.ID, "Children", "kid"); err != nil {
		t.Fatal(err)
	}
	list, err := s.Groups.List(ctx)
	if err != nil || len(list) != 1 || list[0].Name != "Children" {
		t.Fatalf("List = %+v %v", list, err)
	}
	d, _, err := s.Devices.UpsertSeen(ctx, SeenDevice{MAC: "AA:BB:CC:DD:EE:10", At: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Devices.SetGroup(ctx, d.ID, &g.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Groups.Delete(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.Devices.Get(ctx, d.ID)
	if err != nil || got.GroupID != nil {
		t.Fatalf("device must be detached on group delete: %+v %v", got, err)
	}
}
