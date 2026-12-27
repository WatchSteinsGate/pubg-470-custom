#pragma once
#include <cmath>
#include <cstdint>

struct FVector {
    float X = 0, Y = 0, Z = 0;

    FVector operator+(const FVector& o) const { return {X + o.X, Y + o.Y, Z + o.Z}; }
    FVector operator-(const FVector& o) const { return {X - o.X, Y - o.Y, Z - o.Z}; }
    FVector operator*(float s) const { return {X * s, Y * s, Z * s}; }

    float DistToMeters(const FVector& o) const {
        float dx = X - o.X, dy = Y - o.Y, dz = Z - o.Z;
        return std::sqrt(dx * dx + dy * dy + dz * dz) / 100.0f;
    }
};

struct FRotator {
    float Pitch = 0, Yaw = 0, Roll = 0;
};

struct FVector2D {
    float X = 0, Y = 0;
};

struct FMinimalViewInfo {
    FVector Location;
    FRotator Rotation;
    float FOV = 90.0f;
};

inline bool WorldToScreen(
    const FVector& worldPos,
    const FMinimalViewInfo& pov,
    float screenW,
    float screenH,
    FVector2D& outScreen)
{
    constexpr float DEG2RAD = 3.14159265358979323846f / 180.0f;
    float p = pov.Rotation.Pitch * DEG2RAD;
    float y = pov.Rotation.Yaw * DEG2RAD;
    float r = pov.Rotation.Roll * DEG2RAD;

    float sp = std::sinf(p), cp = std::cosf(p);
    float sy = std::sinf(y), cy = std::cosf(y);
    float sr = std::sinf(r), cr = std::cosf(r);

    FVector axisX = { cp * cy, cp * sy, sp };
    FVector axisY = { sr * sp * cy - cr * sy, sr * sp * sy + cr * cy, -sr * cp };
    FVector axisZ = { -(cr * sp * cy + sr * sy), cy * sr - cr * sp * sy, cr * cp };

    FVector delta = worldPos - pov.Location;
    float tX = delta.X * axisY.X + delta.Y * axisY.Y + delta.Z * axisY.Z;
    float tY = delta.X * axisZ.X + delta.Y * axisZ.Y + delta.Z * axisZ.Z;
    float tZ = delta.X * axisX.X + delta.Y * axisX.Y + delta.Z * axisX.Z;

    if (tZ < 1.0f) return false;

    float fovRad = pov.FOV * 0.5f * DEG2RAD;
    float tanHalfFov = std::tanf(fovRad);
    if (tanHalfFov <= 0.001f) return false;

    float cx = screenW * 0.5f;
    float cy_s = screenH * 0.5f;
    outScreen.X = cx + (tX * cx / tanHalfFov) / tZ;
    outScreen.Y = cy_s - (tY * cx / tanHalfFov) / tZ;
    return true;
}
