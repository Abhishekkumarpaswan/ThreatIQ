import axios from "axios";

const API_BASE = "/api";

const api = axios.create({
  baseURL: API_BASE,
  timeout: 5000,
  headers: {
    "Content-Type": "application/json",
  },
});

export const analyzeEvent = async (event) => {
  try {
    const response = await api.post("/analyze-event", event);
    return response.data;
  } catch (error) {
    console.error("Error analyzing event:", error);
    throw error;
  }
};

export const predictAttacks = async (user, timeWindow = 6) => {
  try {
    const response = await api.post("/predict-attacks", {
      user,
      time_window_hours: timeWindow,
    });
    return response.data;
  } catch (error) {
    console.error("Error predicting attacks:", error);
    throw error;
  }
};

export const getThreatIntelligence = async () => {
  try {
    const response = await api.get("/knowledge-graph/threat-intelligence");
    return response.data;
  } catch (error) {
    console.error("Error fetching threat intelligence:", error);
    throw error;
  }
};

export const getUserProfile = async (user) => {
  try {
    const response = await api.get(`/user-profile/${user}`);
    return response.data;
  } catch (error) {
    console.error("Error fetching user profile:", error);
    throw error;
  }
};

export const healthCheck = async () => {
  try {
    const response = await api.get("/health");
    return response.data;
  } catch (error) {
    console.error("Error health check:", error);
    throw error;
  }
};

export const getRecentAlerts = async (limit = 50) => {
  try {
    const response = await api.get(`/recent-alerts?limit=${limit}`);
    return response.data;
  } catch (error) {
    console.error("Error fetching recent alerts:", error);
    throw error;
  }
};
