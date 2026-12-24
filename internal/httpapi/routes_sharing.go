package httpapi

// Routes of the area "sharing": saved hosts shared with other accounts.

var sharingBuilt = []route{
	{"GET /api/host-shares", AccessUser},
	{"POST /api/host-shares", AccessUser},
	{"DELETE /api/host-shares/{id}", AccessUser},
	{"GET /admin/api/host-shares", AccessAdmin},
	{"DELETE /admin/api/host-shares/{id}", AccessAdmin},
}
