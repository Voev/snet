#pragma once
#include <casket/pack/pack.hpp>
#include <casket/nonstd/optional.hpp>

namespace snet::pki
{

struct PKIManagerCommand
{
    std::string command;
    std::string args;

    casket::PackResult<casket::Packer*> pack(casket::Packer& packer) const
    {
        auto res = packer.packMapStart(2);
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        res = packer.pack("cmd");
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        res = packer.pack(command);
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        res = packer.pack("args");
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        res = packer.pack(args);
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        return casket::PackResult<casket::Packer*>(&packer);
    }

    static casket::UnpackResult<PKIManagerCommand> unpack(casket::Unpacker& unpacker)
    {
        auto mapSizeResult = unpacker.unpackMapSize();
        if (!mapSizeResult)
            return casket::UnpackResult<PKIManagerCommand>(mapSizeResult.error());

        size_t mapSize = *mapSizeResult;
        PKIManagerCommand request;

        for (size_t i = 0; i < mapSize; ++i)
        {
            auto keyResult = unpacker.unpackString();
            if (!keyResult)
                return casket::UnpackResult<PKIManagerCommand>(keyResult.error());

            auto key = *keyResult;

            if (key == "cmd")
            {
                auto valueResult = unpacker.unpackString();
                if (!valueResult)
                    return casket::UnpackResult<PKIManagerCommand>(valueResult.error());
                request.command = *valueResult;
            }
            else if (key == "args")
            {
                auto valueResult = unpacker.unpackString();
                if (!valueResult)
                    return casket::UnpackResult<PKIManagerCommand>(valueResult.error());
                request.args = *valueResult;
            }
            else
            {
                auto skipResult = unpacker.unpackString();
                if (!skipResult)
                    return casket::UnpackResult<PKIManagerCommand>(skipResult.error());
            }
        }

        return casket::UnpackResult<PKIManagerCommand>(request);
    }
};

struct PKIManagerResponse
{
    /// @todo: make it integer.
    std::string retcode;
    nonstd::optional<std::string> body;

    casket::PackResult<casket::Packer*> pack(casket::Packer& packer) const
    {
        const size_t mapSize = body.has_value() ? 2 : 1;
        auto res = packer.packMapStart(mapSize);
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        res = packer.pack("retcode");
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        res = packer.pack(retcode);
        if (!res)
            return casket::PackResult<casket::Packer*>(res.error());

        if (body.has_value())
        {
            res = packer.pack("body");
            if (!res)
                return casket::PackResult<casket::Packer*>(res.error());

            res = packer.pack(*body);
            if (!res)
                return casket::PackResult<casket::Packer*>(res.error());
        }

        return casket::PackResult<casket::Packer*>(&packer);
    }

    static casket::UnpackResult<PKIManagerResponse> unpack(casket::Unpacker& unpacker)
    {
        auto mapSizeResult = unpacker.unpackMapSize();
        if (!mapSizeResult)
            return casket::UnpackResult<PKIManagerResponse>(mapSizeResult.error());

        size_t mapSize = *mapSizeResult;
        PKIManagerResponse resp;

        for (size_t i = 0; i < mapSize; ++i)
        {
            auto keyResult = unpacker.unpackString();
            if (!keyResult)
                return casket::UnpackResult<PKIManagerResponse>(keyResult.error());

            auto key = *keyResult;

            if (key == "retcode")
            {
                auto valueResult = unpacker.unpackString();
                if (!valueResult)
                    return casket::UnpackResult<PKIManagerResponse>(valueResult.error());
                resp.retcode = *valueResult;
            }
            else if (key == "body")
            {
                auto valueResult = unpacker.unpackString();
                if (!valueResult)
                    return casket::UnpackResult<PKIManagerResponse>(valueResult.error());
                resp.body = *valueResult;
            }
            else
            {
                auto skipResult = unpacker.unpackString();
                if (!skipResult)
                    return casket::UnpackResult<PKIManagerResponse>(skipResult.error());
            }
        }

        return casket::UnpackResult<PKIManagerResponse>(resp);
    }
};

} // namespace snet::pki