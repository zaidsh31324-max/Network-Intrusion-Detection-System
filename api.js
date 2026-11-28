/**
 * API Service Client
 * Standardized HTTP fetch methods for communicating with Flask REST API.
 */

const API = {
    async get(endpoint) {
        try {
            const res = await fetch(`/api${endpoint}`);
            const json = await res.json();
            if (!res.ok) {
                throw new Error(json.message || `HTTP Error ${res.status}`);
            }
            return json;
        } catch (err) {
            console.error(`GET /api${endpoint} failed:`, err);
            throw err;
        }
    },

    async post(endpoint, data) {
        try {
            const res = await fetch(`/api${endpoint}`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(data)
            });
            const json = await res.json();
            if (!res.ok) {
                throw new Error(json.message || `HTTP Error ${res.status}`);
            }
            return json;
        } catch (err) {
            console.error(`POST /api${endpoint} failed:`, err);
            throw err;
        }
    },

    async postFormData(endpoint, formData) {
        try {
            const res = await fetch(`/api${endpoint}`, {
                method: 'POST',
                body: formData
            });
            const json = await res.json();
            if (!res.ok) {
                throw new Error(json.message || `HTTP Error ${res.status}`);
            }
            return json;
        } catch (err) {
            console.error(`POST FormData /api${endpoint} failed:`, err);
            throw err;
        }
    },

    async delete(endpoint) {
        try {
            const res = await fetch(`/api${endpoint}`, {
                method: 'DELETE'
            });
            const json = await res.json();
            if (!res.ok) {
                throw new Error(json.message || `HTTP Error ${res.status}`);
            }
            return json;
        } catch (err) {
            console.error(`DELETE /api${endpoint} failed:`, err);
            throw err;
        }
    }
};
