/* SPDX-License-Identifier: BSD-2-Clause OR GPL-2.0-only */
/* SPDX-FileCopyrightText: Copyright Amazon.com, Inc. or its affiliates. All rights reserved. */

#ifndef EFA_GTEST_XPU_UTILS_H
#define EFA_GTEST_XPU_UTILS_H

#include <stdbool.h>
#include <stdint.h>
#include <rdma/fabric.h>
#include <rdma/fi_domain.h>
#include <rdma/fi_endpoint.h>
#include <rdma/fi_eq.h>
#include <rdma/fi_xpu.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @brief Whether this build can export queues to an XPU kernel, which is what
 * the provider advertises FI_XPU on: 0 when it was built against an rdma-core
 * without the queue geometry queries. Whether a given device will serve an
 * export is answered by the export itself, not here.
 */
int efa_test_xpu_device_support(void);

/**
 * @brief Set efa_env.use_data_path_direct and return its previous value. FI_XPU
 * is only offered when the direct data path is on, and efa_env is not reachable
 * from C++.
 */
int efa_test_xpu_set_use_data_path_direct(int value);

/**
 * @brief Set data_path_direct_enabled on the QP behind @p ep and return its
 * previous value, so a test can present an endpoint that is not using the
 * direct data path to fi_ep_export_xpu(). Returns -1 when there is no QP.
 */
int efa_test_xpu_set_ep_data_path_direct(struct fid_ep *ep, int value);

/* Hardware queue geometry fed to the efadv_query_qp_wqs seam. */
struct efa_test_xpu_wq_geometry {
	uint32_t num_entries;
	uint32_t entry_size;
	uint32_t max_batch;
	void *buffer;
	void *doorbell;
	/* Report EFADV_WQ_CAPS_64_BIT_REQ_ID. */
	int req_id_64_bit;
};

/**
 * @brief Fill a struct efadv_wq_attr pair from the given geometry.
 * Keeps the struct layout, which only newer rdma-core releases declare, out of
 * the C++ test.
 *
 * @return 0, or -FI_EOPNOTSUPP if this build has no efadv_query_qp_wqs.
 */
int efa_test_xpu_fill_wq_attrs(void *sq_attr, void *rq_attr,
			       const struct efa_test_xpu_wq_geometry *sq,
			       const struct efa_test_xpu_wq_geometry *rq);

/**
 * @brief Attach XPU state to an open counter, as efa_cntr_open() does for a
 * counter opened with FI_XPU, but with caller-provided value buffers. Lets a
 * test reach fi_cntr_export_xpu() without the device memory allocation the
 * real open performs, which needs an XPU runtime. The state takes ownership of
 * both buffers: closing the counter releases them through the XPU context's
 * memory ops.
 */
int efa_test_xpu_install_cntr_state(struct fid_cntr *cntr,
				    struct fid_xpu_ctx *ctx, void *value_dev,
				    void *err_dev);

#ifdef __cplusplus
}
#endif

#endif /* EFA_GTEST_XPU_UTILS_H */
