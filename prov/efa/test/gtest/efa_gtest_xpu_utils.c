/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */
/* SPDX-FileCopyrightText: Copyright Amazon.com, Inc. or its affiliates. All rights reserved. */

#include "efa.h"
#include "efa_av.h"
#include "efa_cntr.h"
#include "efa_mr.h"
#include "efa_xpu.h"
#include "efa_gtest_xpu_utils.h"

int efa_test_xpu_device_support(void)
{
	/* What the provider advertises FI_XPU on: see efa_prov.c. */
	return efa_device_support_data_path_direct(&g_efa_selected_device_list[0]);
}

int efa_test_xpu_set_use_data_path_direct(int value)
{
	int prev = efa_env.use_data_path_direct;

	efa_env.use_data_path_direct = value;
	return prev;
}

int efa_test_xpu_set_ep_data_path_direct(struct fid_ep *ep, int value)
{
	struct efa_base_ep *base_ep =
		container_of(ep, struct efa_base_ep, util_ep.ep_fid);
	int prev;

	if (!base_ep->qp)
		return -1;

	prev = base_ep->qp->data_path_direct_enabled;
	base_ep->qp->data_path_direct_enabled = value;
	return prev;
}

int efa_test_xpu_fill_wq_attrs(void *sq_attr, void *rq_attr,
			       const struct efa_test_xpu_wq_geometry *sq,
			       const struct efa_test_xpu_wq_geometry *rq)
{
#if HAVE_EFADV_QUERY_QP_WQS
	struct efadv_wq_attr *attrs[2] = { (struct efadv_wq_attr *) sq_attr,
					   (struct efadv_wq_attr *) rq_attr };
	const struct efa_test_xpu_wq_geometry *geos[2] = { sq, rq };
	int i;

	for (i = 0; i < 2; i++) {
		memset(attrs[i], 0, sizeof(*attrs[i]));
		attrs[i]->num_entries = geos[i]->num_entries;
		attrs[i]->entry_size = geos[i]->entry_size;
		attrs[i]->max_batch = geos[i]->max_batch;
		attrs[i]->buffer = (uint8_t *) geos[i]->buffer;
		attrs[i]->doorbell = (uint32_t *) geos[i]->doorbell;
#if HAVE_EFADV_WQ_ATTR_CAPS
		if (geos[i]->req_id_64_bit)
			attrs[i]->caps |= EFADV_WQ_CAPS_64_BIT_REQ_ID;
#endif
	}

	return 0;
#else
	return -FI_EOPNOTSUPP;
#endif
}

/* End a CQ read: publish the done cursors it advanced. */
int efa_test_xpu_install_cntr_state(struct fid_cntr *cntr_fid,
				    struct fid_xpu_ctx *ctx, void *value_dev,
				    void *err_dev)
{
	struct efa_cntr *cntr =
		container_of(cntr_fid, struct efa_cntr, util_cntr.cntr_fid);

	if (cntr->xpu_state)
		return -FI_EALREADY;

	cntr->xpu_state = efa_xpu_cntr_state_create(ctx);
	if (!cntr->xpu_state)
		return -FI_ENOMEM;

	cntr->xpu_state->cntr_value_dev = value_dev;
	cntr->xpu_state->cntr_alloc_addr = value_dev;
	cntr->xpu_state->cntr_err_dev = err_dev;
	cntr->xpu_state->cntr_err_alloc_addr = err_dev;
	return 0;
}
